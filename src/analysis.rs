//! From classified events to what the pages show: grouped repeats, a
//! stability score per day, the startup and shutdown history, app reliability
//! and the headline on Home.

use crate::model::{Card, Classified, Issue, Kind, PowerEvent, PowerKind, Severity, SourceStatus};
use crate::timeutil::{self, Day, Tz};
use std::collections::HashMap;

/// Issues of the same rule and subject, e.g. "Photo Viewer stopped working" x12.
#[derive(Clone, Debug)]
pub struct Group {
    /// `rule|subject`, lower case.
    pub key: String,
    pub kind: Kind,
    /// The worst severity of its issues.
    pub severity: Severity,
    pub title: String,
    pub subject: String,
    pub count: usize,
    pub first: i64,
    pub last: i64,
    /// Indexes into `Analysis::issues`, newest first.
    pub issues: Vec<usize>,
}

/// One day of the stability chart.
#[derive(Clone, Debug, PartialEq)]
pub struct DayScore {
    pub day: Day,
    /// 0.0 (very unstable) ..= 10.0 (no problems).
    pub score: f32,
    /// Issues that day, per `Kind::index()`.
    pub counts: [u16; 12],
    /// The worst severity that day, if any issue.
    pub worst: Option<Severity>,
}

/// How a shutdown ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndKind {
    /// Windows shut down or restarted normally.
    Clean,
    /// Power loss, a hard freeze or the power button.
    Unexpected,
    /// A blue screen.
    BlueScreen,
    /// Nothing was recorded either way.
    Unknown,
}

impl EndKind {
    pub fn label(self) -> &'static str {
        match self {
            EndKind::Clean => "Normal",
            EndKind::Unexpected => "Unexpected",
            EndKind::BlueScreen => "Blue screen",
            EndKind::Unknown => "Not recorded",
        }
    }
}

/// One start of Windows, with how the session before it ended.
#[derive(Clone, Debug, PartialEq)]
pub struct BootRecord {
    pub time: i64,
    /// Boot duration (Diagnostics-Performance), when readable.
    pub boot_ms: Option<u32>,
    /// When the previous session ended (shutdown time), if known.
    pub previous_end: Option<i64>,
    pub previous_end_kind: EndKind,
    /// How long the shutdown before this boot took, when measured.
    pub shutdown_ms: Option<u32>,
    /// "Restart requested by Windows Update", "Shut down from Start", …
    pub reason: Option<String>,
    /// The session's length: from this boot to the next shutdown (or now).
    pub uptime_secs: Option<i64>,
}

/// Crash and hang counts for one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppStat {
    pub name: String,
    pub crashes: usize,
    pub hangs: usize,
    pub first: i64,
    pub last: i64,
}

impl AppStat {
    pub fn total(&self) -> usize {
        self.crashes + self.hangs
    }
}

/// The figure on one Home card.
#[derive(Clone, Debug)]
pub struct CardStat {
    pub card: Card,
    pub count: usize,
    pub worst: Option<Severity>,
    pub last: Option<i64>,
    /// The most frequent group's title, for a one-line hint.
    pub top: Option<String>,
}

/// The big status line on Home.
#[derive(Clone, Debug, PartialEq)]
pub struct Headline {
    /// None = all good (green).
    pub tone: Option<Severity>,
    pub title: String,
    pub subtitle: String,
}

/// Everything the pages need, built once per scan.
#[derive(Clone, Debug, Default)]
pub struct Analysis {
    pub now: i64,
    /// The first day covered.
    pub first_day: Day,
    /// The last day covered (today).
    pub last_day: Day,
    /// Newest first.
    pub issues: Vec<Issue>,
    /// Most serious and most recent first.
    pub groups: Vec<Group>,
    /// One per day from `first_day` to `last_day`.
    pub days: Vec<DayScore>,
    /// Newest first.
    pub boots: Vec<BootRecord>,
    /// Most problems first.
    pub apps: Vec<AppStat>,
    /// Failed sign-ins per day (only when the Security log could be read).
    pub signin_failures: Option<Vec<(Day, u32)>>,
    /// Updates that installed fine: (time, title). Newest first.
    pub updates_ok: Vec<(i64, String)>,
    /// What each source gave.
    pub sources: Vec<SourceStatus>,
    /// Windows' own stability index samples, if available.
    pub windows_index: Vec<(i64, f64)>,
    /// Running as administrator when this was read.
    pub elevated: bool,
    /// The crash dump analysis (all dumps found, not only this period).
    pub crash: crate::crash::CrashReport,
}

/// How much one issue of a kind lowers that day's score.
pub fn weight(kind: Kind, severity: Severity) -> f32 {
    let base = match kind {
        Kind::BlueScreen => 4.0,
        Kind::UnexpectedShutdown => 3.0,
        Kind::Hardware => 2.0,
        Kind::Disk => 1.5,
        Kind::AppCrash => 0.6,
        Kind::AppHang => 0.4,
        Kind::UpdateFailed => 0.8,
        Kind::Driver => 0.8,
        Kind::SlowStartup => 0.3,
        Kind::Service => 0.3,
        Kind::Security => 0.3,
        Kind::Other => 0.1,
    };
    match severity {
        Severity::Critical => base,
        Severity::Warning => base * 0.5,
        Severity::Info => 0.0,
    }
}

/// The most one kind can take off a single day, so one noisy app cannot
/// sink the score by itself.
pub fn day_cap(kind: Kind) -> f32 {
    match kind {
        Kind::BlueScreen | Kind::UnexpectedShutdown => 8.0,
        Kind::Hardware | Kind::Disk => 4.0,
        _ => 2.0,
    }
}

/// How much of a day's penalty is still felt the next day.
pub const CARRY: f32 = 0.8;
/// How many earlier days still count.
pub const WINDOW: i32 = 14;

/// Daily stability scores: 10 minus the penalties of that day and a fading
/// share of the days before it, never below 0.
pub fn scores(penalties: &[(Day, f32)], first: Day, last: Day) -> Vec<(Day, f32)> {
    let mut per_day: HashMap<Day, f32> = HashMap::new();
    for (d, p) in penalties {
        *per_day.entry(*d).or_default() += p;
    }
    (first..=last)
        .map(|d| {
            let mut loss = 0.0;
            for back in 0..WINDOW {
                if let Some(p) = per_day.get(&(d - back)) {
                    loss += p * CARRY.powi(back);
                }
            }
            (d, (10.0 - loss).clamp(0.0, 10.0))
        })
        .collect()
}

/// A warning that repeats this many times in the period turns red.
pub const ESCALATE_AT: usize = 5;

fn group_key(issue: &Issue) -> String {
    format!("{}|{}", issue.rule, issue.subject).to_lowercase()
}

/// Groups issues that share a rule and a subject. `issues` must be newest first.
pub fn group(issues: &[Issue]) -> Vec<Group> {
    let mut map: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Group> = Vec::new();
    for (i, issue) in issues.iter().enumerate() {
        let key = group_key(issue);
        match map.get(&key) {
            Some(&g) => {
                let g = &mut groups[g];
                g.count += 1;
                g.first = g.first.min(issue.time);
                g.last = g.last.max(issue.time);
                g.severity = g.severity.max(issue.severity);
                g.issues.push(i);
            }
            None => {
                map.insert(key.clone(), groups.len());
                groups.push(Group {
                    key,
                    kind: issue.kind,
                    severity: issue.severity,
                    title: issue.title.clone(),
                    subject: issue.subject.clone(),
                    count: 1,
                    first: issue.time,
                    last: issue.time,
                    issues: vec![i],
                });
            }
        }
    }
    // Something that keeps failing needs attention even if each single
    // failure is only a warning.
    for g in &mut groups {
        let repeats = matches!(
            g.kind,
            Kind::AppCrash | Kind::AppHang | Kind::Service | Kind::Driver | Kind::Disk
        );
        if repeats && g.severity == Severity::Warning && g.count >= ESCALATE_AT {
            g.severity = Severity::Critical;
        }
    }
    groups.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.last.cmp(&a.last))
            .then(b.count.cmp(&a.count))
    });
    groups
}

/// "This app crashed 12 times since Monday", "Happened once, on 12 Nov",
/// "Happened 3 times since 10 Nov".
pub fn repeat_line(group: &Group, tz: &Tz, now: i64) -> String {
    let since = since_phrase(group.first, tz, now);
    let verb = match group.kind {
        Kind::AppCrash => "This app crashed",
        Kind::AppHang => "This app stopped responding",
        Kind::BlueScreen => "This blue screen happened",
        Kind::UnexpectedShutdown => "This happened",
        Kind::UpdateFailed => "This update failed",
        Kind::Service => "This service failed",
        _ => "This happened",
    };
    match group.count {
        1 => format!("{verb} once, {}", on_phrase(group.first, tz, now)),
        2 => format!("{verb} twice {since}"),
        n => format!("{verb} {n} times {since}"),
    }
}

/// "today", "yesterday", "on Monday" (this week), "on 12 Nov".
pub fn on_phrase(t: i64, tz: &Tz, now: i64) -> String {
    let d = tz.day_of(t);
    let today = tz.day_of(now);
    match today - d {
        0 => "today".into(),
        1 => "yesterday".into(),
        2..=6 => format!("on {}", weekday_name(d)),
        _ => format!("on {}", timeutil::fmt_day_short(d)),
    }
}

/// "since today", "since yesterday", "since Monday", "since 12 Nov".
pub fn since_phrase(t: i64, tz: &Tz, now: i64) -> String {
    let d = tz.day_of(t);
    let today = tz.day_of(now);
    match today - d {
        0 => "today".into(),
        1 => "since yesterday".into(),
        2..=6 => format!("since {}", weekday_name(d)),
        _ => format!("since {}", timeutil::fmt_day_short(d)),
    }
}

fn weekday_name(d: Day) -> &'static str {
    [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ][timeutil::weekday(d) as usize]
}

/// Startup and shutdown history from power events (any order).
pub fn boots(power: &[PowerEvent], issues: &[Issue], now: i64) -> Vec<BootRecord> {
    let mut ev: Vec<&PowerEvent> = power.iter().collect();
    ev.sort_by_key(|e| e.time);
    // Blue screens are recognised by a bug-check issue shortly before a boot.
    let bluescreens: Vec<i64> = issues
        .iter()
        .filter(|i| i.kind == Kind::BlueScreen)
        .map(|i| i.time)
        .collect();
    let mut out: Vec<BootRecord> = Vec::new();
    let mut last_shutdown: Option<i64> = None;
    let mut last_shutdown_ms: Option<u32> = None;
    let mut pending_reason: Option<String> = None;
    let mut unexpected_prev: Option<Option<i64>> = None;
    for e in ev {
        match &e.kind {
            PowerKind::Requested {
                by,
                restart,
                reason,
            } => {
                pending_reason = Some(request_text(by, *restart, reason));
            }
            PowerKind::Shutdown => last_shutdown = Some(e.time),
            PowerKind::ShutdownTime { ms } => last_shutdown_ms = Some(*ms),
            PowerKind::Unexpected { previous } => {
                // Logged just after the boot it belongs to.
                if let Some(b) = out.last_mut() {
                    if e.time - b.time < 15 * 60 {
                        b.previous_end_kind = EndKind::Unexpected;
                        b.previous_end = previous.or(b.previous_end);
                        mark_bluescreen(b, &bluescreens);
                        continue;
                    }
                }
                unexpected_prev = Some(*previous);
            }
            PowerKind::Boot => {
                // Kernel-General 12 and EventLog 6005 both mark a start.
                if out.last().is_some_and(|b| (e.time - b.time).abs() < 180) {
                    continue;
                }
                let mut rec = BootRecord {
                    time: e.time,
                    boot_ms: None,
                    previous_end: None,
                    previous_end_kind: EndKind::Unknown,
                    shutdown_ms: None,
                    reason: None,
                    uptime_secs: None,
                };
                if let Some(prev) = unexpected_prev.take() {
                    rec.previous_end_kind = EndKind::Unexpected;
                    rec.previous_end = prev;
                } else if let Some(t) = last_shutdown {
                    if out.last().is_none_or(|b| t > b.time) {
                        rec.previous_end_kind = EndKind::Clean;
                        rec.previous_end = Some(t);
                        rec.shutdown_ms = last_shutdown_ms;
                        rec.reason = pending_reason.clone();
                    }
                }
                mark_bluescreen(&mut rec, &bluescreens);
                last_shutdown = None;
                last_shutdown_ms = None;
                pending_reason = None;
                out.push(rec);
            }
            PowerKind::BootTime { ms, .. } => {
                // Logged a little after the boot it measures.
                if let Some(b) = out.last_mut() {
                    if e.time >= b.time && b.boot_ms.is_none() {
                        b.boot_ms = Some(*ms);
                    }
                }
            }
            PowerKind::Sleep | PowerKind::Wake => {}
        }
    }
    // Session lengths: until the next boot's recorded end, or now.
    for i in 0..out.len() {
        let end = match out.get(i + 1) {
            Some(next) => next.previous_end,
            None => Some(now),
        };
        out[i].uptime_secs = end.map(|t| (t - out[i].time).max(0));
    }
    out.reverse();
    out
}

/// A plain sentence for a requested restart or shutdown.
pub fn request_text(by: &str, restart: bool, reason: &str) -> String {
    let what = if restart { "Restarted" } else { "Shut down" };
    let by_l = by.trim().to_ascii_lowercase();
    let who = match by_l.as_str() {
        "" => None,
        "trustedinstaller.exe"
        | "mousocoreworker.exe"
        | "wuauclt.exe"
        | "usoclient.exe"
        | "musnotification.exe"
        | "musnotificationux.exe"
        | "tiworker.exe" => Some("to finish installing updates".to_string()),
        "runtimebroker.exe"
        | "explorer.exe"
        | "startmenuexperiencehost.exe"
        | "shellexperiencehost.exe"
        | "winlogon.exe"
        | "logonui.exe" => Some("from the Start menu or sign-in screen".to_string()),
        "shutdown.exe" => Some("by a shutdown command".to_string()),
        _ => Some(format!("by {}", by.trim())),
    };
    let mut text = match who {
        Some(w) => format!("{what} {w}"),
        None => what.to_string(),
    };
    let reason = reason.trim();
    // Windows' generic reasons add nothing for most people.
    let generic = reason.is_empty()
        || reason.starts_with("Other (")
        || reason.eq_ignore_ascii_case("No title for this reason could be found");
    if !generic {
        text.push_str(&format!(" ({reason})"));
    }
    text
}

fn mark_bluescreen(rec: &mut BootRecord, bluescreens: &[i64]) {
    // The bug-check record is written as Windows starts after the crash,
    // so it sits within a few minutes after the boot.
    if bluescreens
        .iter()
        .any(|&t| t >= rec.time - 120 && t <= rec.time + 15 * 60)
    {
        rec.previous_end_kind = EndKind::BlueScreen;
    }
}

/// Which apps crash and hang most.
pub fn app_stats(issues: &[Issue]) -> Vec<AppStat> {
    let mut map: HashMap<String, AppStat> = HashMap::new();
    for i in issues {
        if !matches!(i.kind, Kind::AppCrash | Kind::AppHang) || i.subject.is_empty() {
            continue;
        }
        let e = map
            .entry(i.subject.to_lowercase())
            .or_insert_with(|| AppStat {
                name: i.subject.clone(),
                crashes: 0,
                hangs: 0,
                first: i.time,
                last: i.time,
            });
        if i.kind == Kind::AppCrash {
            e.crashes += 1;
        } else {
            e.hangs += 1;
        }
        e.first = e.first.min(i.time);
        e.last = e.last.max(i.time);
    }
    let mut v: Vec<AppStat> = map.into_values().collect();
    v.sort_by(|a, b| {
        b.total()
            .cmp(&a.total())
            .then(b.last.cmp(&a.last))
            .then(a.name.cmp(&b.name))
    });
    v
}

/// Builds the analysis from classified records.
pub fn build(
    classified: Vec<Classified>,
    now: i64,
    days: u32,
    tz: &Tz,
    sources: Vec<SourceStatus>,
    windows_index: Vec<(i64, f64)>,
    elevated: bool,
) -> Analysis {
    let last_day = tz.day_of(now);
    let first_day = last_day - days.max(1) as i32 + 1;
    let start = tz.day_start(first_day);
    let mut issues = Vec::new();
    let mut power = Vec::new();
    let mut signins: HashMap<Day, u32> = HashMap::new();
    let mut signin_seen = false;
    let mut updates_ok = Vec::new();
    for c in classified {
        match c {
            Classified::Issue(i) if i.time >= start => issues.push(*i),
            Classified::Power(p) => power.push(p),
            Classified::SignInFailure { time } if time >= start => {
                signin_seen = true;
                *signins.entry(tz.day_of(time)).or_default() += 1;
            }
            Classified::UpdateInstalled { time, title } if time >= start => {
                updates_ok.push((time, title))
            }
            _ => {}
        }
    }
    issues.sort_by(|a, b| b.time.cmp(&a.time).then(a.title.cmp(&b.title)));
    dedupe(&mut issues);
    updates_ok.sort_by_key(|u| std::cmp::Reverse(u.0));

    // Scores: penalties per day, each kind capped per day.
    let mut per: HashMap<(Day, Kind), f32> = HashMap::new();
    let mut day_counts: HashMap<Day, ([u16; 12], Option<Severity>)> = HashMap::new();
    for i in &issues {
        let d = tz.day_of(i.time);
        *per.entry((d, i.kind)).or_default() += weight(i.kind, i.severity);
        let e = day_counts.entry(d).or_insert(([0; 12], None));
        e.0[i.kind.index()] = e.0[i.kind.index()].saturating_add(1);
        e.1 = e.1.max(Some(i.severity));
    }
    let penalties: Vec<(Day, f32)> = per
        .iter()
        .map(|((d, k), p)| (*d, p.min(day_cap(*k))))
        .collect();
    let days_v = scores(&penalties, first_day, last_day)
        .into_iter()
        .map(|(day, score)| {
            let (counts, worst) = day_counts.get(&day).copied().unwrap_or(([0; 12], None));
            DayScore {
                day,
                score,
                counts,
                worst,
            }
        })
        .collect();

    let groups = group(&issues);
    let mut boots = boots(&power, &issues, now);
    boots.retain(|b| b.time >= start);
    let apps = app_stats(&issues);
    let signin_failures = signin_seen.then(|| {
        let mut v: Vec<(Day, u32)> = signins.into_iter().collect();
        v.sort();
        v
    });
    let signin_failures = signin_failures.or_else(|| {
        sources
            .iter()
            .any(|s| s.name == "Security" && s.problem.is_none())
            .then(Vec::new)
    });
    Analysis {
        now,
        first_day,
        last_day,
        issues,
        groups,
        days: days_v,
        boots,
        apps,
        signin_failures,
        updates_ok,
        sources,
        windows_index,
        elevated,
        crash: Default::default(),
    }
}

/// Drops the same problem seen twice: a reliability record copying an event,
/// or a crash dump and its bug-check event (the event is kept, and gains the
/// driver name from the dump).
fn dedupe(issues: &mut Vec<Issue>) {
    use crate::model::Origin;
    let mut keep = vec![true; issues.len()];
    for i in 0..issues.len() {
        if !keep[i] {
            continue;
        }
        for j in i + 1..issues.len() {
            if !keep[j] || (issues[i].time - issues[j].time).abs() > 20 * 60 {
                if issues[i].time - issues[j].time > 20 * 60 {
                    break;
                }
                continue;
            }
            let (a, b) = (&issues[i], &issues[j]);
            if a.kind != b.kind {
                continue;
            }
            let near = (a.time - b.time).abs() <= 5;
            let same_rule_subject = a.rule == b.rule && a.subject.eq_ignore_ascii_case(&b.subject);
            match (&a.origin, &b.origin) {
                (Origin::Reliability, Origin::Event { .. }) if near && same_rule_subject => {
                    keep[i] = false;
                }
                (Origin::Event { .. }, Origin::Reliability) if near && same_rule_subject => {
                    keep[j] = false;
                }
                (Origin::Dump { .. }, Origin::Event { .. })
                | (Origin::Event { .. }, Origin::Dump { .. })
                    if a.kind == Kind::BlueScreen && a.code == b.code =>
                {
                    // Keep the one with more detail (the dump names a driver).
                    let (dump, event) = if matches!(a.origin, Origin::Dump { .. }) {
                        (i, j)
                    } else {
                        (j, i)
                    };
                    let subject = issues[dump].subject.clone();
                    let tech = issues[dump].tech.clone();
                    let (what, cause, steps) = (
                        issues[dump].what.clone(),
                        issues[dump].cause.clone(),
                        issues[dump].steps.clone(),
                    );
                    let ev = &mut issues[event];
                    if ev.subject.is_empty() && !subject.is_empty() {
                        ev.subject = subject;
                        // The dump's verdict says more than the stop code alone.
                        ev.what = what;
                        ev.cause = cause;
                        ev.steps = steps;
                    }
                    for t in tech {
                        if !ev.tech.iter().any(|(k, _)| *k == t.0) {
                            ev.tech.push(t);
                        }
                    }
                    keep[dump] = false;
                }
                _ => {}
            }
        }
    }
    let mut it = keep.iter();
    issues.retain(|_| *it.next().unwrap_or(&true));
}

/// Figures for the Home cards over the last `days` days.
pub fn cards(a: &Analysis, tz: &Tz, days: i32) -> Vec<CardStat> {
    let from = tz.day_start(a.last_day - days + 1);
    Kind::CARDS
        .iter()
        .map(|&card| {
            let kinds = card.kinds();
            let mut count = 0;
            let mut worst = None;
            let mut last = None;
            // Minor (green) items are not counted on the cards.
            for i in a
                .issues
                .iter()
                .filter(|i| i.time >= from && i.severity > Severity::Info)
            {
                if kinds.contains(&i.kind) {
                    count += 1;
                    worst = worst.max(Some(i.severity));
                    last = last.max(Some(i.time));
                }
            }
            let top = a
                .groups
                .iter()
                .filter(|g| {
                    kinds.contains(&g.kind) && g.last >= from && g.severity > Severity::Info
                })
                .max_by_key(|g| (g.severity, g.count))
                .map(|g| g.title.clone());
            CardStat {
                card,
                count,
                worst,
                last,
                top,
            }
        })
        .collect()
}

/// Groups that need attention over the last `days` days: serious ones, and
/// warnings that repeat.
pub fn attention<'a>(a: &'a Analysis, tz: &Tz, days: i32) -> Vec<&'a Group> {
    let from = tz.day_start(a.last_day - days + 1);
    a.groups
        .iter()
        .filter(|g| g.last >= from && g.kind.card().is_some())
        .filter(|g| {
            g.severity == Severity::Critical || (g.severity == Severity::Warning && g.count >= 3)
        })
        .collect()
}

/// The big status on Home, for the last `days` days.
pub fn headline(a: &Analysis, tz: &Tz, days: i32) -> Headline {
    let span = match days {
        1 => "today".to_string(),
        7 => "this week".to_string(),
        n => format!("in the last {n} days"),
    };
    let need = attention(a, tz, days);
    let from = tz.day_start(a.last_day - days + 1);
    let minor = a
        .issues
        .iter()
        .filter(|i| i.time >= from && i.kind.card().is_some() && i.severity > Severity::Info)
        .count();
    match need.len() {
        0 if minor == 0 => Headline {
            tone: None,
            title: format!("Your PC has been stable {span}"),
            subtitle: "No crashes, blue screens or failed updates were recorded.".into(),
        },
        0 => Headline {
            tone: None,
            title: format!("Your PC has been stable {span}"),
            subtitle: format!(
                "{minor} minor {} recorded. Nothing needs your attention.",
                if minor == 1 {
                    "thing was"
                } else {
                    "things were"
                }
            ),
        },
        n => {
            let serious = need.iter().any(|g| g.severity == Severity::Critical);
            Headline {
                tone: Some(if serious {
                    Severity::Critical
                } else {
                    Severity::Warning
                }),
                title: if n == 1 {
                    "1 problem needs attention".into()
                } else {
                    format!("{n} problems need attention")
                },
                subtitle: format!(
                    "The most important: {}. Open it to see what to do.",
                    need[0].title.trim_end_matches('.')
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Origin;

    fn issue(kind: Kind, sev: Severity, time: i64, subject: &str) -> Issue {
        Issue {
            kind,
            severity: sev,
            time,
            title: format!("{subject} problem"),
            subject: subject.into(),
            what: String::new(),
            cause: String::new(),
            steps: vec![],
            code: None,
            code_name: None,
            rule: format!("rule/{}", kind.key()),
            tech: vec![],
            raw_message: String::new(),
            raw_xml: String::new(),
            origin: Origin::Event {
                channel: "System".into(),
                record_id: time as u64,
            },
        }
    }

    const DAY: i64 = 86_400;
    const NOW: i64 = 20_000 * DAY + 12 * 3600;

    #[test]
    fn score_is_ten_without_problems_and_recovers() {
        let s = scores(&[], 0, 3);
        assert!(s.iter().all(|(_, v)| (*v - 10.0).abs() < 1e-6));
        let s = scores(&[(1, 4.0)], 0, 4);
        assert_eq!(s[0].1, 10.0);
        assert!((s[1].1 - 6.0).abs() < 1e-5);
        assert!((s[2].1 - (10.0 - 4.0 * CARRY)).abs() < 1e-5);
        assert!(
            s[3].1 > s[2].1 && s[4].1 > s[3].1,
            "score recovers day by day"
        );
        let s = scores(&[(0, 30.0)], 0, 0);
        assert_eq!(s[0].1, 0.0, "never below zero");
    }

    #[test]
    fn penalties_are_capped_per_kind_and_day() {
        let tz = Tz::Fixed(0);
        let crashes: Vec<Classified> = (0..50)
            .map(|n| {
                Classified::Issue(Box::new(issue(
                    Kind::AppCrash,
                    Severity::Critical,
                    NOW - 3600 + n,
                    "Tunebox",
                )))
            })
            .collect();
        let a = build(crashes, NOW, 7, &tz, vec![], vec![], false);
        let today = a.days.last().unwrap();
        assert!((today.score - (10.0 - day_cap(Kind::AppCrash))).abs() < 1e-4);
        assert_eq!(today.counts[Kind::AppCrash.index()], 50);
        assert_eq!(a.days.len(), 7);
    }

    #[test]
    fn repeats_are_grouped_with_a_plain_line() {
        let tz = Tz::Fixed(0);
        let mut v = vec![
            issue(Kind::AppCrash, Severity::Warning, NOW - 100, "Tunebox"),
            issue(Kind::AppCrash, Severity::Critical, NOW - 3 * DAY, "Tunebox"),
            issue(Kind::AppCrash, Severity::Warning, NOW - 200, "PhotoNest"),
            issue(Kind::AppCrash, Severity::Warning, NOW - 2 * DAY, "tunebox"),
        ];
        v.sort_by_key(|i| std::cmp::Reverse(i.time));
        let g = group(&v);
        assert_eq!(g.len(), 2);
        let t = g.iter().find(|g| g.subject == "Tunebox").unwrap();
        assert_eq!(t.count, 3);
        assert_eq!(t.severity, Severity::Critical);
        assert_eq!(t.first, NOW - 3 * DAY);
        // Serious groups come first.
        assert_eq!(g[0].subject, "Tunebox");
        let line = repeat_line(t, &tz, NOW);
        assert!(
            line.starts_with("This app crashed 3 times since "),
            "{line}"
        );
        let one = g.iter().find(|g| g.subject == "PhotoNest").unwrap();
        assert_eq!(repeat_line(one, &tz, NOW), "This app crashed once, today");
    }

    #[test]
    fn boot_history_pairs_shutdowns_and_unexpected_ends() {
        let t0 = NOW - 5 * DAY;
        let power = vec![
            PowerEvent {
                time: t0,
                kind: PowerKind::Boot,
            },
            PowerEvent {
                time: t0 + 60,
                kind: PowerKind::BootTime {
                    ms: 41_000,
                    main_path_ms: None,
                },
            },
            PowerEvent {
                time: t0 + DAY - 10,
                kind: PowerKind::Requested {
                    by: "Windows Update".into(),
                    restart: true,
                    reason: String::new(),
                },
            },
            PowerEvent {
                time: t0 + DAY,
                kind: PowerKind::Shutdown,
            },
            PowerEvent {
                time: t0 + DAY + 50,
                kind: PowerKind::Boot,
            },
            // The same start seen through the other log.
            PowerEvent {
                time: t0 + DAY + 70,
                kind: PowerKind::Boot,
            },
            PowerEvent {
                time: t0 + 2 * DAY,
                kind: PowerKind::Boot,
            },
            PowerEvent {
                time: t0 + 2 * DAY + 30,
                kind: PowerKind::Unexpected {
                    previous: Some(t0 + 2 * DAY - 600),
                },
            },
        ];
        let b = boots(&power, &[], NOW);
        assert_eq!(b.len(), 3);
        // Newest first.
        assert_eq!(b[0].previous_end_kind, EndKind::Unexpected);
        assert_eq!(b[0].previous_end, Some(t0 + 2 * DAY - 600));
        assert_eq!(b[1].previous_end_kind, EndKind::Clean);
        assert!(b[1].reason.as_deref().unwrap().contains("Windows Update"));
        assert_eq!(
            request_text(
                "TrustedInstaller.exe",
                true,
                "Operating System: Upgrade (Planned)"
            ),
            "Restarted to finish installing updates (Operating System: Upgrade (Planned))"
        );
        assert_eq!(
            request_text("RuntimeBroker.exe", false, "Other (Unplanned)"),
            "Shut down from the Start menu or sign-in screen"
        );
        assert_eq!(b[2].boot_ms, Some(41_000));
        assert_eq!(b[2].uptime_secs, Some(DAY));
        assert_eq!(b[0].uptime_secs, Some(NOW - (t0 + 2 * DAY)));
    }

    #[test]
    fn repeating_warnings_turn_red() {
        let v: Vec<Issue> = (0..ESCALATE_AT as i64)
            .map(|n| issue(Kind::AppCrash, Severity::Warning, NOW - n * 60, "Tunebox"))
            .collect();
        assert_eq!(group(&v)[0].severity, Severity::Critical);
        assert_eq!(group(&v[..ESCALATE_AT - 1])[0].severity, Severity::Warning);
        let other: Vec<Issue> = (0..9)
            .map(|n| issue(Kind::Other, Severity::Info, NOW - n * 60, "x"))
            .collect();
        assert_eq!(group(&other)[0].severity, Severity::Info);
    }

    #[test]
    fn blue_screen_marks_the_boot() {
        let t = NOW - DAY;
        let power = vec![PowerEvent {
            time: t,
            kind: PowerKind::Boot,
        }];
        let bs = issue(Kind::BlueScreen, Severity::Critical, t + 90, "");
        let b = boots(&power, &[bs], NOW);
        assert_eq!(b[0].previous_end_kind, EndKind::BlueScreen);
    }

    #[test]
    fn app_ranking_and_headline() {
        let tz = Tz::Fixed(0);
        let mut c = Vec::new();
        for n in 0..4 {
            c.push(Classified::Issue(Box::new(issue(
                Kind::AppCrash,
                Severity::Warning,
                NOW - n * 600,
                "Tunebox",
            ))));
        }
        c.push(Classified::Issue(Box::new(issue(
            Kind::AppHang,
            Severity::Warning,
            NOW - 50,
            "PhotoNest",
        ))));
        let a = build(c, NOW, 30, &tz, vec![], vec![], false);
        assert_eq!(a.apps[0].name, "Tunebox");
        assert_eq!(a.apps[0].crashes, 4);
        assert_eq!(a.apps[1].hangs, 1);
        let h = headline(&a, &tz, 7);
        assert_eq!(h.tone, Some(Severity::Warning));
        assert_eq!(h.title, "1 problem needs attention");

        let calm = build(vec![], NOW, 30, &tz, vec![], vec![], false);
        let h = headline(&calm, &tz, 7);
        assert_eq!(h.tone, None);
        assert_eq!(h.title, "Your PC has been stable this week");
        let cards = cards(&a, &tz, 7);
        assert_eq!(cards.len(), 8);
        assert_eq!(cards[2].count, 5);
    }

    #[test]
    fn reliability_copies_and_dumps_are_merged() {
        let tz = Tz::Fixed(0);
        let ev = issue(Kind::AppCrash, Severity::Warning, NOW - 100, "Tunebox");
        let mut rel = ev.clone();
        rel.origin = Origin::Reliability;
        rel.time += 1;
        let mut bs = issue(Kind::BlueScreen, Severity::Critical, NOW - 5000, "");
        bs.code = Some("0x0000009F".into());
        let mut dump = bs.clone();
        dump.origin = Origin::Dump {
            file: "a.dmp".into(),
        };
        dump.subject = "examplenet.sys".into();
        dump.time -= 120;
        let c = vec![ev, rel, bs, dump]
            .into_iter()
            .map(|i| Classified::Issue(Box::new(i)))
            .collect();
        let a = build(c, NOW, 7, &tz, vec![], vec![], false);
        assert_eq!(a.issues.len(), 2);
        let b = a
            .issues
            .iter()
            .find(|i| i.kind == Kind::BlueScreen)
            .unwrap();
        assert!(matches!(b.origin, Origin::Event { .. }));
        assert_eq!(b.subject, "examplenet.sys");
    }
}
