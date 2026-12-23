//! Turns raw events and crash dumps into plain-language issues, power
//! records and counts, using the knowledge base.

use crate::kb::{self, EventInfo};
use crate::model::{
    parse_num, same_provider, Classified, CrashDump, Issue, Kind, Origin, PowerEvent, PowerKind,
    RawEvent, Severity,
};

/// Information-level events that are read even though they are not
/// problems: starts, shutdowns, sleep, restarts requested, update successes.
const INFO_EVENTS: &[(&str, u32)] = &[
    ("Microsoft-Windows-Kernel-General", 12),
    ("Microsoft-Windows-Kernel-General", 13),
    ("EventLog", 6005),
    ("EventLog", 6006),
    ("EventLog", 6008),
    ("User32", 1074),
    ("Microsoft-Windows-Kernel-Power", 42),
    ("Microsoft-Windows-Kernel-Power", 107),
    ("Microsoft-Windows-Power-Troubleshooter", 1),
    ("Microsoft-Windows-WindowsUpdateClient", 19),
    ("MsiInstaller", 1033),
    ("Microsoft-Windows-Diagnostics-Performance", 100),
    ("Microsoft-Windows-Diagnostics-Performance", 200),
    ("Microsoft-Windows-Security-Auditing", 4625),
];

/// Whether an event is worth reading in full (rendering its XML and message).
/// Decided from the cheap system values, before the expensive work: every
/// critical, error and warning event, plus the information events EventForge
/// uses or explains.
pub fn wanted(provider: &str, id: u32, level: u8) -> bool {
    if (1..=3).contains(&level) {
        return true;
    }
    INFO_EVENTS
        .iter()
        .any(|(p, i)| *i == id && same_provider(p, provider))
        || kb::event(provider, id).is_some()
}

/// The file name at the end of a path, without ` (HOST)`-style suffixes.
pub fn file_name(path: &str) -> String {
    let p = path.trim();
    // The last one: "C:\Program Files (x86)\App\app.exe (PC)".
    let p = match p.rfind(" (") {
        Some(i) if p.ends_with(')') => &p[..i],
        _ => p,
    };
    p.rsplit(['\\', '/']).next().unwrap_or(p).trim().to_string()
}

/// `\Device\Harddisk1\DR1` → `Disk 1`; anything else is returned trimmed.
pub fn disk_name(raw: &str) -> String {
    let t = raw.trim();
    let lower = t.to_ascii_lowercase();
    if let Some(i) = lower.find("harddisk") {
        let digits: String = lower[i + 8..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() && !lower[i..].starts_with("harddiskvolume") {
            return format!("Disk {digits}");
        }
    }
    t.to_string()
}

/// A code as `0x` + 8 upper-case hex digits.
pub fn hex8(code: u32) -> String {
    format!("0x{code:08X}")
}

fn level_name(level: u8) -> &'static str {
    match level {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Not set",
    }
}

fn base_issue(ev: &RawEvent, kind: Kind, severity: Severity) -> Issue {
    let mut tech = vec![
        ("Log".to_string(), ev.channel.clone()),
        ("Provider".to_string(), ev.provider.clone()),
        ("Event ID".to_string(), ev.event_id.to_string()),
        ("Level".to_string(), level_name(ev.level).to_string()),
        ("Record".to_string(), ev.record_id.to_string()),
    ];
    if !ev.computer.is_empty() {
        tech.push(("Computer".to_string(), ev.computer.clone()));
    }
    for (i, (name, value)) in ev.data.iter().take(30).enumerate() {
        let v = value.trim();
        if v.is_empty() {
            continue;
        }
        let name = if name.is_empty() {
            format!("Data {}", i + 1)
        } else {
            name.clone()
        };
        let v: String = v.chars().take(400).collect();
        tech.push((name, v));
    }
    Issue {
        kind,
        severity,
        time: ev.time,
        title: String::new(),
        subject: String::new(),
        what: String::new(),
        cause: String::new(),
        steps: Vec::new(),
        code: None,
        code_name: None,
        rule: format!("{}/{}", ev.provider, ev.event_id),
        tech,
        raw_message: ev.message.clone(),
        raw_xml: ev.xml.clone(),
        origin: if ev.channel == "Reliability" {
            Origin::Reliability
        } else {
            Origin::Event {
                channel: ev.channel.clone(),
                record_id: ev.record_id,
            }
        },
    }
}

/// Values for the knowledge-base placeholders, taken from the event's data.
fn values(ev: &RawEvent) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = Vec::new();
    let mut put = |name: &'static str, value: Option<&str>| {
        if let Some(x) = value.map(str::trim).filter(|x| !x.is_empty()) {
            if !v.iter().any(|(n, _)| *n == name) {
                v.push((name, x.to_string()));
            }
        }
    };
    let p = ev.provider.as_str();
    if same_provider(p, "Service Control Manager") {
        put("service", ev.get_or_nth("param1", 0));
        put("program", ev.get("param2"));
    }
    if same_provider(p, "Application Error")
        || same_provider(p, "Application Hang")
        || same_provider(p, "Windows Error Reporting")
    {
        put("app", ev.get_or_nth("AppName", 0));
        put("module", ev.get_or_nth("ModuleName", 3));
    }
    for name in ["updateTitle", "UpdateTitle", "PackageIdentifier"] {
        put("update", ev.get(name));
    }
    if ev.channel == "Reliability"
        && same_provider(p, "Microsoft-Windows-WindowsUpdateClient")
        && ev.event_id == 20
    {
        // Reliability records have the same values without their names.
        put("update", ev.nth(1));
        if let Some(c) = ev.nth(0).and_then(parse_num) {
            put("code", Some(&hex8(c as u32)));
        }
    }
    for name in [
        "errorCode",
        "ErrorCode",
        "HResult",
        "Status",
        "ExceptionCode",
    ] {
        if let Some(c) = ev.get(name).and_then(parse_num) {
            put("code", Some(&hex8(c as u32)));
        }
    }
    for name in ["DriverName", "ServiceName", "Driver", "DriverFileName"] {
        put("driver", ev.get(name));
    }
    for name in [
        "DeviceInstanceId",
        "DeviceName",
        "DeviceDescription",
        "FriendlyName",
        "Name",
    ] {
        put("device", ev.get(name));
    }
    for name in ["DriveName", "VolumeName", "Drive", "VolumeCorrelationId"] {
        if name == "VolumeCorrelationId" {
            continue;
        }
        put("volume", ev.get(name));
    }
    if same_provider(p, "Disk") || same_provider(p, "Ntfs") {
        if let Some(raw) = ev.nth(0) {
            if raw.to_ascii_lowercase().contains("harddisk") && !raw.contains("Volume") {
                let d = disk_name(raw);
                put("disk", Some(&d));
            } else if raw.len() <= 3 && raw.ends_with(':') {
                put("volume", Some(raw));
            }
        }
    }
    if same_provider(p, "Microsoft-Windows-Diagnostics-Performance") {
        // Startup and shutdown slowed by an app, driver or service.
        put("app", ev.get("FriendlyName").or_else(|| ev.get("Name")));
    }
    for name in ["AppName", "Application", "ProcessName", "Image"] {
        if let Some(a) = ev.get(name) {
            let f = file_name(a);
            put("app", Some(&f));
        }
    }
    if let Some(s) = ev.get("BootTime").or_else(|| ev.get("ShutdownTime")) {
        if let Some(ms) = parse_num(s) {
            put("seconds", Some(&format!("{}", (ms + 500) / 1000)));
        }
    }
    v
}

fn fill_from(entry: &EventInfo, values: &[(&str, String)], issue: &mut Issue) {
    let vals: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();
    issue.title = kb::fill(entry.title, &vals);
    issue.what = kb::fill(entry.what, &vals);
    issue.cause = kb::fill(entry.cause, &vals);
    issue.steps = entry.steps.iter().map(|s| kb::fill(s, &vals)).collect();
}

/// The subject an issue of this kind is grouped by.
fn subject_for(kind: Kind, values: &[(&str, String)]) -> String {
    let get = |n: &str| values.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone());
    let order: &[&str] = match kind {
        Kind::AppCrash | Kind::AppHang => &["app"],
        Kind::UpdateFailed => &["update", "code"],
        Kind::Service => &["service"],
        Kind::Driver => &["driver", "device", "service"],
        Kind::Disk => &["disk", "volume"],
        Kind::SlowStartup => &["app", "driver", "device"],
        Kind::Hardware => &["device"],
        _ => &["app", "service", "driver"],
    };
    order.iter().find_map(|n| get(n)).unwrap_or_default()
}

/// Classifies one raw event. Usually one result; Kernel-Power 41 gives both
/// an issue and a power record.
pub fn classify(ev: &RawEvent) -> Vec<Classified> {
    let p = ev.provider.as_str();
    let id = ev.event_id;
    let power = |kind: PowerKind| {
        Classified::Power(PowerEvent {
            time: ev.time,
            kind,
        })
    };

    // Power and session records.
    if same_provider(p, "Microsoft-Windows-Kernel-General") && ev.channel != "Reliability" {
        match id {
            12 => return vec![power(PowerKind::Boot)],
            13 => return vec![power(PowerKind::Shutdown)],
            _ => {}
        }
    }
    if same_provider(p, "EventLog") {
        match id {
            6005 => return vec![power(PowerKind::Boot)],
            6006 => return vec![power(PowerKind::Shutdown)],
            6008 => return vec![power(PowerKind::Unexpected { previous: None })],
            6009 | 6013 => return vec![Classified::Ignore],
            _ => {}
        }
    }
    if same_provider(p, "User32") && id == 1074 {
        let by = ev
            .get_or_nth("param1", 0)
            .map(file_name)
            .unwrap_or_default();
        let kind_text = ev.get_or_nth("param5", 4).unwrap_or("").to_lowercase();
        let reason = ev.get_or_nth("param3", 2).unwrap_or("").to_string();
        return vec![power(PowerKind::Requested {
            by,
            restart: kind_text.contains("restart") || kind_text.contains("reboot"),
            reason,
        })];
    }
    if same_provider(p, "Microsoft-Windows-Kernel-Power") {
        match id {
            42 => return vec![power(PowerKind::Sleep)],
            107 => return vec![power(PowerKind::Wake)],
            _ => {}
        }
    }
    if same_provider(p, "Microsoft-Windows-Power-Troubleshooter") && id == 1 {
        return vec![power(PowerKind::Wake)];
    }
    if same_provider(p, "Microsoft-Windows-Security-Auditing") && id == 4625 {
        return vec![Classified::SignInFailure { time: ev.time }];
    }
    if same_provider(p, "Microsoft-Windows-WindowsUpdateClient") && id == 19 {
        let title = ev
            .get("updateTitle")
            .or_else(|| ev.nth(0))
            .unwrap_or("An update")
            .to_string();
        return vec![Classified::UpdateInstalled {
            time: ev.time,
            title,
        }];
    }
    if same_provider(p, "MsiInstaller") && id == 1033 {
        // Name, version, language, status (0 = it worked), maker.
        let name = ev.nth(0).unwrap_or("").trim();
        if name.is_empty() || ev.nth(3).map(str::trim) != Some("0") {
            return vec![Classified::Ignore];
        }
        let version = ev.nth(1).unwrap_or("").trim();
        return vec![Classified::UpdateInstalled {
            time: ev.time,
            title: format!("{name} {version}").trim().to_string(),
        }];
    }
    if same_provider(p, "Microsoft-Windows-Diagnostics-Performance") {
        if id == 100 {
            let ms = ev.num("BootTime").unwrap_or(0) as u32;
            let main = ev.num("MainPathBootTime").map(|v| v as u32);
            let mut out = vec![Classified::Power(PowerEvent {
                // Logged a while after the start it measures.
                time: ev.time,
                kind: PowerKind::BootTime {
                    ms,
                    main_path_ms: main,
                },
            })];
            if ms >= 120_000 || (ev.level != 0 && ev.level <= 3 && ms >= 60_000) {
                out.push(Classified::Issue(Box::new(slow(ev, ms, true))));
            }
            return out;
        }
        if id == 200 {
            let ms = ev.num("ShutdownTime").unwrap_or(0) as u32;
            let mut out = vec![power(PowerKind::ShutdownTime { ms })];
            if ms >= 90_000 {
                out.push(Classified::Issue(Box::new(slow(ev, ms, false))));
            }
            return out;
        }
    }
    if same_provider(p, "Microsoft-Windows-WER-SystemErrorReporting") && id == 1001 {
        return vec![Classified::Issue(Box::new(bugcheck_event(ev)))];
    }
    if same_provider(p, "Microsoft-Windows-Kernel-Power") && id == 41 {
        let issue = kernel_power_41(ev);
        return vec![
            power(PowerKind::Unexpected { previous: None }),
            Classified::Issue(Box::new(issue)),
        ];
    }
    if same_provider(p, "Ntfs") && id == 98 {
        // Logged at every start for healthy drives too; only the warning and
        // error forms mean a check is needed.
        if !(1..=3).contains(&ev.level) {
            return vec![Classified::Ignore];
        }
        let mut issue = base_issue(ev, Kind::Disk, Severity::Warning);
        let drive = ev.get("DriveName").unwrap_or("").trim().to_string();
        let vals: Vec<(&str, &str)> = vec![("volume", drive.as_str())];
        issue.title = kb::fill("{volume} needs a disk check", &vals);
        issue.what = kb::fill(
            "Windows found something wrong in the file system of {volume} and wants to check and repair it.",
            &vals,
        );
        issue.cause = "Often after a power cut or a hard shutdown; repeated reports can mean the disk itself is wearing out.".into();
        issue.steps = vec![
            "Back up important files from this drive.".into(),
            "Restart the PC; Windows usually repairs the drive while starting.".into(),
            "If it comes back, open Command Prompt as administrator and run: chkdsk /scan".into(),
        ];
        issue.subject = drive;
        issue.rule = "Ntfs/98".into();
        return vec![Classified::Issue(Box::new(issue))];
    }
    if same_provider(p, ".NET Runtime") && id == 1026 {
        return vec![Classified::Issue(Box::new(dotnet_crash(ev)))];
    }

    let vals = values(ev);
    if let Some(entry) = kb::event(p, id) {
        let mut issue = base_issue(ev, entry.kind, entry.severity);
        fill_from(entry, &vals, &mut issue);
        issue.subject = subject_for(entry.kind, &vals);
        if let Some((_, code)) = vals.iter().find(|(n, _)| *n == "code") {
            issue.code = Some(code.clone());
        }
        refine(ev, &mut issue, &vals);
        return vec![Classified::Issue(Box::new(issue))];
    }

    // Not in the knowledge base: only errors are shown, as minor items.
    if ev.level == 1 || ev.level == 2 {
        let mut issue = base_issue(ev, Kind::Other, Severity::Info);
        let source = friendly_provider(p);
        issue.title = format!("{source} reported an error");
        issue.what = format!(
            "Windows recorded an error from {source} (event {id}). EventForge does not have a plain explanation for this one yet."
        );
        issue.cause = "Many such errors are harmless and come and go. It matters only if it repeats often or you notice a problem at the same time.".into();
        issue.steps = vec![
            "If you do not notice anything wrong, you can ignore it.".into(),
            "If it repeats and something is not working, open the technical details and search the web for the source and event ID.".into(),
        ];
        issue.rule = format!("generic/{}/{}", p, id);
        issue.subject = subject_for(Kind::Other, &vals);
        return vec![Classified::Issue(Box::new(issue))];
    }
    vec![Classified::Ignore]
}

/// `Microsoft-Windows-Kernel-PnP` → `Kernel-PnP`.
pub fn friendly_provider(p: &str) -> String {
    let t = p.trim();
    match t.get(..18) {
        Some(p) if t.len() > 18 && p.eq_ignore_ascii_case("Microsoft-Windows-") => t[18..].into(),
        _ => t.to_string(),
    }
}

/// Adds what the codes in an event say: update error meanings, app crash
/// exception meanings and where an app crashed.
fn refine(ev: &RawEvent, issue: &mut Issue, vals: &[(&str, String)]) {
    match issue.kind {
        Kind::UpdateFailed => {
            if let Some(code) = issue.code.as_deref().and_then(parse_num) {
                if let Some(info) = kb::update_error(code as u32) {
                    if !info.name.is_empty() {
                        issue.code_name = Some(info.name.to_string());
                    }
                    issue.cause = format!(
                        "{} Windows gave the error code {}: {}",
                        issue.cause,
                        hex8(code as u32),
                        info.meaning
                    );
                    let mut steps: Vec<String> = info.steps.iter().map(|s| s.to_string()).collect();
                    for s in std::mem::take(&mut issue.steps) {
                        if !steps.contains(&s) {
                            steps.push(s);
                        }
                    }
                    issue.steps = steps;
                } else {
                    issue.cause = format!(
                        "{} Windows gave the error code {}, which EventForge has no explanation for; searching the web for it usually finds one.",
                        issue.cause,
                        hex8(code as u32)
                    );
                }
            }
        }
        Kind::AppCrash => app_crash(ev, issue, vals),
        _ => {}
    }
}

fn app_crash(ev: &RawEvent, issue: &mut Issue, vals: &[(&str, String)]) {
    let get = |n: &str| {
        vals.iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let app = get("app");
    let module = get("module");
    // Application Error 1000: exception code is the 7th value, hex without 0x.
    let code = ev
        .get("ExceptionCode")
        .or_else(|| {
            if same_provider(&ev.provider, "Application Error") {
                ev.nth(6)
            } else {
                None
            }
        })
        .and_then(|c| {
            let c = c.trim();
            if c.starts_with("0x") || c.starts_with("0X") {
                parse_num(c)
            } else {
                u64::from_str_radix(c, 16).ok()
            }
        });
    if let Some(code) = code {
        let code = code as u32;
        issue.code = Some(hex8(code));
        if let Some(info) = kb::exception(code) {
            if !info.name.is_empty() {
                issue.code_name = Some(info.name.to_string());
            }
            issue.cause = format!("{} {}", issue.cause, info.meaning)
                .trim()
                .to_string();
            for s in info.steps {
                let s = s.to_string();
                if !issue.steps.contains(&s) {
                    issue.steps.push(s);
                }
            }
        }
    }
    if !module.is_empty() && !app.is_empty() {
        let m = module.to_ascii_lowercase();
        let where_ = if m == app.to_ascii_lowercase() {
            "The error was inside the app's own program file.".to_string()
        } else if SYSTEM_MODULES.contains(&m.as_str()) {
            format!("The error surfaced in {module}, a part of Windows the app was using. That usually still means a problem in the app, not in Windows.")
        } else {
            format!("The error was inside {module}, a part loaded by the app (an add-on, plug-in or shared library). Updating or removing what that file belongs to often helps.")
        };
        issue.what = format!("{} {where_}", issue.what).trim().to_string();
    }
}

const SYSTEM_MODULES: &[&str] = &[
    "ntdll.dll",
    "kernelbase.dll",
    "kernel32.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "combase.dll",
    "user32.dll",
    "win32u.dll",
    "gdi32.dll",
    "ole32.dll",
    "rpcrt4.dll",
    "vcruntime140.dll",
    "msvcp140.dll",
    "coreclr.dll",
    "clr.dll",
    "kernel.appcore.dll",
    "unknown",
];

fn slow(ev: &RawEvent, ms: u32, boot: bool) -> Issue {
    let mut issue = base_issue(ev, Kind::SlowStartup, Severity::Warning);
    let secs = (ms + 500) / 1000;
    let dur = crate::timeutil::fmt_dur(secs as i64);
    if boot {
        issue.title = format!("Windows took {dur} to start");
        issue.what = format!(
            "From switching on to a usable desktop took about {dur}. A typical PC with an SSD needs well under a minute."
        );
        issue.cause = "Too many programs starting with Windows, a slow or nearly full disk, pending updates, or a driver that is slow to load.".into();
        issue.steps = vec![
            "Open Task Manager > Startup apps and disable the programs you do not need straight away.".into(),
            "Make sure the system drive has at least 15% free space.".into(),
            "Install pending Windows updates and restart once more.".into(),
            "If it stays slow, look for \"slowed down startup\" items in the timeline: they name the app or driver.".into(),
        ];
        issue.rule = "perf/boot".into();
    } else {
        issue.title = format!("Shutting down took {dur}");
        issue.what = format!("Windows needed about {dur} to shut down, longer than usual.");
        issue.cause = "An app or service that was slow to close, or updates being installed during the shutdown.".into();
        issue.steps = vec![
            "Close programs before shutting down to see whether one of them is the cause.".into(),
            "If updates were installing, this is expected and should not repeat.".into(),
        ];
        issue.rule = "perf/shutdown".into();
    }
    issue
}

/// Parses `0x0000009f (0x0000000000000003, 0x…, 0x…, 0x…)`.
pub fn parse_bugcheck_text(text: &str) -> Option<(u32, [u64; 4])> {
    let t = text.trim();
    let (code, rest) = match t.find('(') {
        Some(i) => (&t[..i], &t[i + 1..]),
        None => (t, ""),
    };
    let code = parse_num(code.trim())? as u32;
    let mut params = [0u64; 4];
    for (i, part) in rest.trim_end_matches(')').split(',').take(4).enumerate() {
        params[i] = parse_num(part.trim()).unwrap_or(0);
    }
    Some((code, params))
}

fn apply_bugcheck(issue: &mut Issue, code: u32, params: [u64; 4]) {
    issue.code = Some(hex8(code));
    match kb::bugcheck(code) {
        Some(b) => {
            issue.code_name = Some(b.name.to_string());
            issue.title = format!("Blue screen: {}", b.title.trim_end_matches('.'));
            issue.what = b.what.to_string();
            issue.cause = b.cause.to_string();
            issue.steps = b.steps.iter().map(|s| s.to_string()).collect();
        }
        None => {
            issue.title = "Blue screen: Windows stopped to protect itself".into();
            issue.what = format!(
                "Windows hit a problem it could not safely continue from and restarted. The stop code was {}.",
                hex8(code)
            );
            issue.cause = "EventForge has no plain explanation for this stop code. Drivers, faulty memory and overheating are the usual causes of blue screens.".into();
            issue.steps = vec![
                "Install all Windows updates and the latest drivers from your PC or part maker."
                    .into(),
                "Search the web for the stop code to see what others found.".into(),
                "If blue screens repeat, run Windows Memory Diagnostic.".into(),
            ];
        }
    }
    issue.rule = format!("bugcheck/{}", hex8(code & 0x0FFF_FFFF));
    issue.tech.push(("Stop code".into(), hex8(code)));
    for (i, p) in params.iter().enumerate() {
        issue
            .tech
            .push((format!("Parameter {}", i + 1), format!("0x{p:016X}")));
    }
}

fn bugcheck_event(ev: &RawEvent) -> Issue {
    let mut issue = base_issue(ev, Kind::BlueScreen, Severity::Critical);
    let text = ev.get_or_nth("param1", 0).unwrap_or("");
    match parse_bugcheck_text(text) {
        Some((code, params)) => apply_bugcheck(&mut issue, code, params),
        None => {
            issue.title = "Blue screen: Windows stopped to protect itself".into();
            issue.what =
                "Windows hit a problem it could not safely continue from and restarted.".into();
            issue.cause = "The stop code could not be read from the record.".into();
            issue.rule = "bugcheck/unknown".into();
        }
    }
    if let Some(dump) = ev.get_or_nth("param2", 1) {
        issue.tech.push(("Dump file".into(), dump.to_string()));
    }
    issue
}

/// A crash dump file as an issue.
pub fn classify_dump(d: &CrashDump) -> Issue {
    let time = d.crash_time.unwrap_or(d.file_time);
    let mut issue = Issue {
        kind: Kind::BlueScreen,
        severity: Severity::Critical,
        time,
        title: String::new(),
        subject: d.driver.clone().unwrap_or_default(),
        what: String::new(),
        cause: String::new(),
        steps: Vec::new(),
        code: None,
        code_name: None,
        rule: String::new(),
        tech: vec![
            ("Dump file".into(), d.file.clone()),
            ("Dump type".into(), d.dump_type.clone()),
            ("Size".into(), format!("{} KB", d.size / 1024)),
        ],
        raw_message: String::new(),
        raw_xml: String::new(),
        origin: Origin::Dump {
            file: d.file.clone(),
        },
    };
    if let Some(b) = d.build {
        issue.tech.push(("Windows build".into(), b.to_string()));
    }
    apply_bugcheck(&mut issue, d.bugcheck, d.params);
    // Parameter meanings, where known.
    if let Some(m) = kb::params::meanings(d.bugcheck) {
        for (i, meaning) in m.iter().enumerate() {
            let label = format!("Parameter {}", i + 1);
            if let Some(slot) = issue.tech.iter_mut().find(|(k, _)| *k == label) {
                let note = kb::params::value_note(d.bugcheck, i, d.params[i])
                    .map(|n| format!(", {n}"))
                    .unwrap_or_default();
                slot.1 = format!("{}  ({meaning}{note})", slot.1);
            }
        }
    }
    if d.live {
        issue.kind = Kind::Driver;
        issue.severity = Severity::Warning;
        issue.title = match &d.driver {
            Some(drv) => {
                format!("{drv} stopped responding; Windows recovered without a blue screen")
            }
            None => "A driver stopped responding; Windows recovered without a blue screen".into(),
        };
        issue.what = format!(
            "Windows noticed a problem ({}) and restarted the part that hung instead of stopping with a blue screen. It saved a report about it.",
            issue.code_name.as_deref().unwrap_or("a driver problem")
        );
        issue.rule = format!("livedump/{}", hex8(d.bugcheck & 0x0FFF_FFFF));
        if issue.steps.is_empty() {
            issue.steps.push("Install the newest driver for the device named here (graphics drivers are the most common).".into());
        }
    }
    if let Some(u) = d.uptime_secs {
        issue.tech.push((
            "Windows had been running for".into(),
            crate::timeutil::fmt_dur(u as i64),
        ));
    }
    match &d.driver {
        Some(drv) => {
            let sure = d.confidence.unwrap_or_default();
            issue.tech.push((
                "Likely cause".into(),
                format!("{drv} ({})", sure.label().to_lowercase()),
            ));
            let what = kb::drivers::describe(drv);
            issue.what = format!(
                "{} The crash dump points at {what}{}.",
                issue.what,
                match sure {
                    crate::model::Confidence::High => "",
                    _ => " (likely, not certain)",
                }
            );
            if !d.live {
                issue.cause = format!("{} {}", d.driver_note, issue.cause)
                    .trim()
                    .to_string();
            }
            let step = match kb::drivers::known(drv) {
                Some(k) => format!("{drv} is {}. {}", k.what, k.update),
                None => format!("Find out what {drv} belongs to (search its name) and update or reinstall that driver or program."),
            };
            issue.steps.insert(0, step);
        }
        None => {
            if !d.driver_note.is_empty() {
                issue.tech.push(("Driver".into(), d.driver_note.clone()));
            }
            if !d.suspects.is_empty() {
                issue
                    .tech
                    .push(("Also active".into(), d.suspects.join(", ")));
            }
        }
    }
    if d.driver.is_some() && !d.suspects.is_empty() {
        issue
            .tech
            .push(("Also active".into(), d.suspects.join(", ")));
    }
    issue
}

fn kernel_power_41(ev: &RawEvent) -> Issue {
    let mut issue = base_issue(ev, Kind::UnexpectedShutdown, Severity::Critical);
    let entry = kb::event(&ev.provider, 41);
    if let Some(e) = entry {
        fill_from(e, &[], &mut issue);
    } else {
        issue.title = "Windows restarted without shutting down properly".into();
        issue.what =
            "The PC started again, but the previous session did not end with a normal shutdown."
                .into();
        issue.cause = "Power loss, holding the power button, or a hard freeze or crash.".into();
    }
    let code = ev.num("BugcheckCode").unwrap_or(0) as u32;
    let held = ev
        .get("LongPowerButtonPressDetected")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let sleeping = ev.num("SleepInProgress").unwrap_or(0) != 0;
    if held {
        issue.severity = Severity::Warning;
        issue.cause = "Windows saw the power button held down, so someone switched the PC off by hand, probably because it had frozen.".into();
    } else if code != 0 {
        let name = kb::bugcheck(code).map(|b| b.name).unwrap_or("");
        issue.cause = format!(
            "This restart followed a blue screen (stop code {}{}). See the blue screen entry for what to do.",
            hex8(code),
            if name.is_empty() { String::new() } else { format!(", {name}") }
        );
        issue.code = Some(hex8(code));
    } else if sleeping {
        issue.cause = "The PC lost power or stopped while it was going to sleep or waking up. Sleep problems usually come from a driver (graphics, network, USB) or from the power settings.".into();
    }
    issue.rule = "Microsoft-Windows-Kernel-Power/41".into();
    issue
}

fn dotnet_crash(ev: &RawEvent) -> Issue {
    let mut issue = base_issue(ev, Kind::AppCrash, Severity::Warning);
    let text = if ev.message.is_empty() {
        ev.nth(0).unwrap_or("").to_string()
    } else {
        ev.message.clone()
    };
    let field = |label: &str| {
        text.lines().find_map(|l| {
            l.trim()
                .strip_prefix(label)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
    };
    let app = field("Application:").unwrap_or_default();
    let exception = field("Exception Info:").unwrap_or_default();
    let vals = vec![("app", app.clone())];
    match kb::event(&ev.provider, 1026) {
        Some(e) => fill_from(e, &vals, &mut issue),
        None => {
            let v: Vec<(&str, &str)> = vals.iter().map(|(n, v)| (*n, v.as_str())).collect();
            issue.title = kb::fill("{app} closed because of an unhandled error", &v);
            issue.what =
                "An app built on .NET hit an error it did not handle, so .NET closed it.".into();
            issue.cause = "A bug in the app, a missing or damaged file it needs, or settings it could not read.".into();
            issue.steps = vec![
                "Update the app, or repair or reinstall it.".into(),
                "Install the latest .NET runtime updates through Windows Update.".into(),
            ];
        }
    }
    if !exception.is_empty() {
        issue.code_name = Some(
            exception
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string(),
        );
    }
    issue.subject = app;
    issue.rule = ".NET Runtime/1026".into();
    issue
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(provider: &str, id: u32, level: u8, data: &[(&str, &str)]) -> RawEvent {
        RawEvent {
            channel: "System".into(),
            provider: provider.into(),
            event_id: id,
            level,
            time: 1_800_000_000,
            record_id: 7,
            computer: "DESKTOP-TEST".into(),
            data: data
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            ..Default::default()
        }
    }

    fn issue_of(c: Vec<Classified>) -> Issue {
        c.into_iter()
            .find_map(|c| match c {
                Classified::Issue(i) => Some(*i),
                _ => None,
            })
            .expect("an issue")
    }

    #[test]
    fn helpers() {
        assert_eq!(
            file_name("C:\\Windows\\system32\\winlogon.exe (DESKTOP-1)"),
            "winlogon.exe"
        );
        assert_eq!(
            file_name("C:\\Program Files (x86)\\Tunebox\\tunebox.exe (DESKTOP-1)"),
            "tunebox.exe"
        );
        assert_eq!(file_name("tunebox.exe"), "tunebox.exe");
        // A provider named in another script must not stop the program.
        assert_eq!(friendly_provider("aサービス管理者"), "aサービス管理者");
        assert!(!same_provider("aサービス管理者", "Disk"));
        assert_eq!(parse_num("-2147483648"), Some(0x8000_0000));
        assert_eq!(disk_name("\\Device\\Harddisk1\\DR1"), "Disk 1");
        assert_eq!(hex8(0x9f), "0x0000009F");
        assert_eq!(
            parse_bugcheck_text("0x0000009f (0x0000000000000003, 0xffffb00c, 0x0, 0x10)"),
            Some((0x9f, [3, 0xffffb00c, 0, 0x10]))
        );
        assert_eq!(
            friendly_provider("Microsoft-Windows-Kernel-PnP"),
            "Kernel-PnP"
        );
    }

    #[test]
    fn power_records() {
        let c = classify(&ev("Microsoft-Windows-Kernel-General", 12, 4, &[]));
        assert!(matches!(&c[0], Classified::Power(p) if p.kind == PowerKind::Boot));
        let c = classify(&ev("EventLog", 6006, 4, &[]));
        assert!(matches!(&c[0], Classified::Power(p) if p.kind == PowerKind::Shutdown));
        let c = classify(&ev(
            "User32",
            1074,
            4,
            &[
                (
                    "param1",
                    "C:\\Windows\\servicing\\TrustedInstaller.exe (PC)",
                ),
                ("param2", "PC"),
                ("param3", "Operating System: Upgrade (Planned)"),
                ("param4", "0x80020003"),
                ("param5", "restart"),
            ],
        ));
        match &c[0] {
            Classified::Power(PowerEvent {
                kind: PowerKind::Requested { by, restart, .. },
                ..
            }) => {
                assert_eq!(by, "TrustedInstaller.exe");
                assert!(restart);
            }
            other => panic!("{other:?}"),
        }
        let c = classify(&ev(
            "Microsoft-Windows-Diagnostics-Performance",
            100,
            2,
            &[("BootTime", "150000"), ("MainPathBootTime", "60000")],
        ));
        assert_eq!(c.len(), 2);
        assert_eq!(issue_of(c).kind, Kind::SlowStartup);
        let c = classify(&ev("Microsoft-Windows-Security-Auditing", 4625, 0, &[]));
        assert!(matches!(c[0], Classified::SignInFailure { .. }));
    }

    #[test]
    fn kernel_power_41_variants() {
        let c = classify(&ev(
            "Microsoft-Windows-Kernel-Power",
            41,
            1,
            &[("BugcheckCode", "0"), ("SleepInProgress", "0")],
        ));
        assert_eq!(c.len(), 2);
        let i = issue_of(c);
        assert_eq!(i.kind, Kind::UnexpectedShutdown);
        assert_eq!(i.severity, Severity::Critical);
        let i = issue_of(classify(&ev(
            "Microsoft-Windows-Kernel-Power",
            41,
            1,
            &[
                ("BugcheckCode", "159"),
                ("LongPowerButtonPressDetected", "false"),
            ],
        )));
        assert_eq!(i.code.as_deref(), Some("0x0000009F"));
        let i = issue_of(classify(&ev(
            "Microsoft-Windows-Kernel-Power",
            41,
            1,
            &[
                ("BugcheckCode", "0"),
                ("LongPowerButtonPressDetected", "true"),
            ],
        )));
        assert_eq!(i.severity, Severity::Warning);
        assert!(i.cause.contains("power button"));
    }

    #[test]
    fn bugcheck_record_and_dump() {
        let i = issue_of(classify(&ev(
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            2,
            &[
                (
                    "param1",
                    "0x0000007e (0xffffffffc0000005, 0xfffff80312345678, 0x0, 0x0)",
                ),
                ("param2", "C:\\Windows\\Minidump\\112426-1-01.dmp"),
            ],
        )));
        assert_eq!(i.kind, Kind::BlueScreen);
        assert_eq!(i.code.as_deref(), Some("0x0000007E"));
        assert_eq!(
            i.code_name.as_deref(),
            Some("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED")
        );
        assert!(i.title.starts_with("Blue screen: "));
        assert_eq!(i.rule, "bugcheck/0x0000007E");

        let d = CrashDump {
            file: "112426-1-01.dmp".into(),
            size: 2 << 20,
            file_time: 1_800_000_100,
            crash_time: Some(1_800_000_000),
            bugcheck: 0x1000_007E,
            params: [1, 2, 3, 4],
            dump_type: "Small memory dump".into(),
            build: Some(26100),
            driver: Some("examplenet.sys".into()),
            driver_note: String::new(),
            confidence: Some(crate::model::Confidence::High),
            ..Default::default()
        };
        let i = classify_dump(&d);
        assert_eq!(i.time, 1_800_000_000);
        assert_eq!(i.subject, "examplenet.sys");
        assert_eq!(i.rule, "bugcheck/0x0000007E");
        assert!(i.steps[0].contains("examplenet.sys"));
    }

    #[test]
    fn unknown_errors_are_minor_and_unknown_warnings_ignored() {
        let i = issue_of(classify(&ev("Contoso-Thing", 4242, 2, &[])));
        assert_eq!(i.kind, Kind::Other);
        assert_eq!(i.severity, Severity::Info);
        assert!(i.title.contains("Contoso-Thing"));
        assert!(matches!(
            classify(&ev("Contoso-Thing", 4242, 3, &[]))[0],
            Classified::Ignore
        ));
    }

    #[test]
    fn installs_and_reliability_copies() {
        let msi = |status: &str| {
            classify(&ev(
                "MsiInstaller",
                1033,
                4,
                &[
                    ("", "Tunebox"),
                    ("", "2.1.0"),
                    ("", "1033"),
                    ("", status),
                    ("", "Tunebox Ltd"),
                ],
            ))
        };
        assert!(
            matches!(&msi("0")[0], Classified::UpdateInstalled { title, .. } if title == "Tunebox 2.1.0")
        );
        assert!(matches!(msi("1603")[0], Classified::Ignore));
        // The same failed update from the log and from the reliability records.
        let log = ev(
            "Microsoft-Windows-WindowsUpdateClient",
            20,
            2,
            &[("errorCode", "0x800f0922"), ("updateTitle", "KB1")],
        );
        let mut copy = ev(
            "Microsoft-Windows-WindowsUpdateClient",
            20,
            2,
            &[("", "0x800f0922"), ("", "KB1"), ("", "{guid}")],
        );
        copy.channel = "Reliability".into();
        let (a, b) = (issue_of(classify(&log)), issue_of(classify(&copy)));
        assert_eq!((&a.subject, &a.code), (&b.subject, &b.code));
        assert_eq!(a.subject, "KB1");
    }

    #[test]
    fn dotnet_crash_reads_the_app() {
        let mut e = ev(".NET Runtime", 1026, 2, &[]);
        e.channel = "Application".into();
        e.data = vec![(
            String::new(),
            "Application: Tunebox.exe\nFramework Version: v4.0\nDescription: The process was terminated due to an unhandled exception.\nException Info: System.IO.FileNotFoundException\n   at Tunebox.Main()".into(),
        )];
        let i = issue_of(classify(&e));
        assert_eq!(i.subject, "Tunebox.exe");
        assert_eq!(
            i.code_name.as_deref(),
            Some("System.IO.FileNotFoundException")
        );
    }
}
