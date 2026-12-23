//! The "copy for support" report (HTML or text), the command-line summary,
//! and masking of private details (user names, the computer name, SIDs,
//! e-mail addresses and folders under a user profile).

use crate::analysis::{self, Analysis, Group};
use crate::model::{Issue, Kind, Severity};
use crate::timeutil::{self, Tz};

/// Report options.
#[derive(Clone, Debug)]
pub struct ReportOptions {
    pub days: i32,
    /// Replace user names, the computer name, SIDs and personal folders.
    pub mask: bool,
    /// Include minor (green) items.
    pub include_minor: bool,
    /// Include technical details for each problem.
    pub technical: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        ReportOptions {
            days: 30,
            mask: true,
            include_minor: false,
            technical: true,
        }
    }
}

/// Replaces private details in text.
#[derive(Clone, Debug, Default)]
pub struct Masker {
    /// Words to replace with `<user>` (account names), longest first.
    users: Vec<String>,
    /// Replaced with `<computer>`.
    computers: Vec<String>,
}

impl Masker {
    /// A masker for this PC: the current user and computer name.
    pub fn for_this_pc() -> Masker {
        let mut users = Vec::new();
        let mut computers = Vec::new();
        if let Ok(u) = std::env::var("USERNAME") {
            users.push(u);
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let p = std::path::PathBuf::from(profile);
            if let Some(name) = p.file_name() {
                users.push(name.to_string_lossy().into_owned());
            }
        }
        if let Ok(c) = std::env::var("COMPUTERNAME") {
            computers.push(c);
        }
        Masker::new(users, computers)
    }

    pub fn new(users: Vec<String>, computers: Vec<String>) -> Masker {
        let clean = |mut v: Vec<String>| {
            v.retain(|s| s.trim().chars().count() >= 2);
            v.sort_by_key(|s| std::cmp::Reverse(s.len()));
            v.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            v
        };
        Masker {
            users: clean(users),
            computers: clean(computers),
        }
    }

    /// Masks `text`.
    pub fn mask(&self, text: &str) -> String {
        let mut s = mask_unc_hosts(text);
        s = mask_sids(&s);
        s = mask_emails(&s);
        // Known names first: they are replaced whole, also with spaces.
        for c in &self.computers {
            s = replace_host_ci(&s, c, "<computer>");
        }
        for u in &self.users {
            s = replace_word_ci(&s, u, "<user>");
        }
        s = mask_profile_paths(&s);
        mask_domain_users(&s)
    }
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-' || c == '.'
}

/// Like [`replace_word_ci`], but also takes a domain that follows the name:
/// `PC-ONE.corp.example` -> `<computer>`.
fn replace_host_ci(text: &str, host: &str, with: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, token) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let start = token
            .find(|c: char| c.is_alphanumeric())
            .unwrap_or(token.len());
        let core = &token[start..];
        let fqdn = core.get(..host.len()).is_some_and(|p| {
            p.eq_ignore_ascii_case(host)
                && core[host.len()..]
                    .strip_prefix('.')
                    .is_some_and(|d| d.starts_with(|c: char| c.is_alphanumeric()))
        });
        if fqdn {
            let end = core.find(|c: char| !is_word_char(c)).unwrap_or(core.len());
            out.push_str(&token[..start]);
            out.push_str(with);
            out.push_str(&core[end..]);
        } else {
            out.push_str(token);
        }
    }
    replace_word_ci(&out, host, with)
}

/// Replaces whole-word, case-insensitive occurrences of `word`.
pub fn replace_word_ci(text: &str, word: &str, with: &str) -> String {
    if word.is_empty() {
        return text.to_string();
    }
    let lower = text.to_lowercase();
    let w = word.to_lowercase();
    // Lower-casing can change lengths for some scripts; fall back to exact matching then.
    if lower.len() != text.len() || w.len() != word.len() {
        return text.replace(word, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(pos) = lower[i..].find(&w) {
        let start = i + pos;
        let end = start + w.len();
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_word_char(c));
        let after_ok = text[end..].chars().next().is_none_or(|c| {
            !is_word_char(c)
                || (c == '.' && !text[end + 1..].starts_with(|c: char| c.is_alphanumeric()))
        });
        out.push_str(&text[i..start]);
        if before_ok && after_ok {
            out.push_str(with);
        } else {
            out.push_str(&text[start..end]);
        }
        i = end;
    }
    out.push_str(&text[i..]);
    out
}

/// `C:\Users\Alex\Downloads\x.exe` → `C:\Users\<user>\Downloads\x.exe`;
/// also `/Users/…` and `file:_C:\Users\…` forms.
fn mask_profile_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let lower = rest.to_ascii_lowercase();
        let hit = ["\\users\\", "/users/"]
            .iter()
            .filter_map(|p| lower.find(p).map(|i| (i, p.len())))
            .min();
        let Some((i, len)) = hit else {
            out.push_str(rest);
            return out;
        };
        let name_start = i + len;
        out.push_str(&rest[..name_start]);
        let after = &rest[name_start..];
        const STOPS: [char; 16] = [
            '\\', '/', '"', '\'', '\n', '\r', '\t', ';', ',', ')', '<', '>', ':', '|', '*', '?',
        ];
        let end = after.find(STOPS).unwrap_or(after.len());
        // "John Smith\Downloads": a name may have spaces when a separator
        // follows it. Otherwise it ends at the first space.
        let whole = after[end..].starts_with(['\\', '/', '"']) && end <= 64;
        let name_len = if whole {
            end
        } else {
            after[..end].find(' ').unwrap_or(end)
        };
        let name = &after[..name_len];
        let keep = ["public", "default", "all users", "default user"]
            .iter()
            .any(|k| name.eq_ignore_ascii_case(k));
        if keep || name.is_empty() {
            out.push_str(name);
        } else {
            out.push_str("<user>");
        }
        rest = &after[name_len..];
    }
}

/// Network paths name a computer: `\\OFFICE-PC\ADMIN$\Minidump` →
/// `\\<computer>\ADMIN$\Minidump` (dump folders opened from another PC).
/// Device paths (`\\?\`, `\\.\`) and `localhost` stay.
fn mask_unc_hosts(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(r"\\") {
        out.push_str(&rest[..i + 2]);
        let after = &rest[i + 2..];
        let len = after
            .find([
                '\\', '/', '"', '\'', ' ', '\n', '\r', '\t', ';', ',', ')', '<', '>',
            ])
            .unwrap_or(after.len());
        let host = &after[..len];
        // "C:\\Windows" (a doubled separator) is not a network path.
        let mid_path = out[..out.len() - 2]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == ':' || c == '\\' || c == '.');
        let keep = mid_path
            || host.is_empty()
            || host == "?"
            || host == "."
            || host.eq_ignore_ascii_case("localhost");
        if keep {
            out.push_str(host);
        } else {
            out.push_str("<computer>");
        }
        rest = &after[len..];
    }
    out.push_str(rest);
    out
}

/// Account SIDs (`S-1-5-21-…`) → `<SID>`. Well-known short SIDs stay.
fn mask_sids(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("S-1-5-21-") {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let len = after
            .find(|c: char| !(c.is_ascii_digit() || c == '-' || c == 'S'))
            .unwrap_or(after.len());
        out.push_str("<SID>");
        rest = &after[len..];
    }
    out.push_str(rest);
    out
}

/// `name@example.com` → `<email>`.
fn mask_emails(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, token) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let core = token.trim_matches(|c: char| !c.is_alphanumeric());
        if let Some(at) = core.find('@') {
            let (user, domain) = (&core[..at], &core[at + 1..]);
            if !user.is_empty() && domain.contains('.') && !domain.starts_with('.') {
                out.push_str(&token.replace(core, "<email>"));
                continue;
            }
        }
        out.push_str(token);
    }
    out
}

/// `DOMAIN\name` account forms (from shutdown records) → `DOMAIN\<user>`,
/// except Windows' own accounts.
fn mask_domain_users(text: &str) -> String {
    // Windows' own accounts ("NT AUTHORITY\SYSTEM" is split at the space).
    const KEEP: &[&str] = &["AUTHORITY", "SERVICE", "BUILTIN", "Manager", "Host", "NT"];
    let mut out = String::with_capacity(text.len());
    for (i, token) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if let Some((dom, user)) = token.split_once('\\') {
            let simple = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
            };
            if simple(dom)
                && simple(user)
                && !dom.ends_with(':')
                && !KEEP.iter().any(|k| k.eq_ignore_ascii_case(dom))
                && !user.contains('.')
            {
                out.push_str(dom);
                out.push_str("\\<user>");
                continue;
            }
        }
        out.push_str(token);
    }
    out
}

fn groups_in_range<'a>(a: &'a Analysis, tz: &Tz, o: &ReportOptions) -> Vec<&'a Group> {
    let from = tz.day_start(a.last_day - o.days + 1);
    a.groups
        .iter()
        .filter(|g| g.last >= from)
        .filter(|g| o.include_minor || g.severity > Severity::Info)
        .collect()
}

fn latest<'a>(a: &'a Analysis, g: &Group) -> &'a Issue {
    &a.issues[g.issues[0]]
}

/// The startups inside the report's period.
fn boots_in_range<'a>(
    a: &'a Analysis,
    tz: &Tz,
    o: &ReportOptions,
) -> Vec<&'a analysis::BootRecord> {
    let from = tz.day_start(a.last_day - o.days + 1);
    a.boots.iter().filter(|b| b.time >= from).collect()
}

/// A technical value for the report. The "Computer" of an event is always a PC
/// name, also one this PC had before it was renamed.
fn tech_value(m: &Masker, o: &ReportOptions, key: &str, value: &str) -> String {
    if o.mask && key == "Computer" {
        "<computer>".into()
    } else {
        m.mask(value)
    }
}

/// "Installed shortly before it first happened: …" for the report.
fn changes_line(a: &Analysis, g: &Group, tz: &Tz) -> Option<String> {
    let list: Vec<String> = analysis::changes_before(a, g)
        .iter()
        .map(|(t, title)| format!("{title} ({})", timeutil::fmt_datetime(*t, tz)))
        .collect();
    (!list.is_empty()).then(|| list.join("; "))
}

fn sev_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "SERIOUS",
        Severity::Warning => "WARNING",
        Severity::Info => "MINOR",
    }
}

/// The plain summary printed by `--summary`.
pub fn summary(a: &Analysis, tz: &Tz, o: &ReportOptions) -> String {
    let m = if o.mask {
        Masker::for_this_pc()
    } else {
        Masker::default()
    };
    let mut s = String::new();
    let h = analysis::headline(a, tz, o.days);
    s.push_str(&format!("{}\n{}\n\n", h.title, m.mask(&h.subtitle)));
    for c in analysis::cards(a, tz, o.days) {
        let state = if c.count == 0 {
            c.card.all_clear().to_string()
        } else {
            format!("{} ({})", c.count, c.worst.map(|w| w.short()).unwrap_or(""))
        };
        s.push_str(&format!("  {:<24} {}\n", c.card.title(), state));
    }
    let recent: Vec<&analysis::DayScore> =
        a.days.iter().rev().take(o.days.max(1) as usize).collect();
    if let Some(today) = recent.first() {
        let low = recent.iter().map(|d| d.score).fold(10.0f32, f32::min);
        s.push_str(&format!(
            "\nStability today: {:.1} / 10 (lowest in this period: {:.1})\n",
            today.score, low
        ));
    }
    let groups = groups_in_range(a, tz, o);
    if !groups.is_empty() {
        s.push_str("\nWhat happened:\n");
        for g in groups.iter().take(15) {
            let line = analysis::repeat_line(g, tz, a.now);
            s.push_str(&format!(
                "  [{}] {} ({})\n",
                sev_word(g.severity),
                m.mask(&g.title),
                line.to_lowercase()
            ));
        }
        if groups.len() > 15 {
            s.push_str(&format!("  … and {} more\n", groups.len() - 15));
        }
    }
    let unread: Vec<&str> = a
        .sources
        .iter()
        .filter(|s| s.needs_admin)
        .map(|s| s.name.as_str())
        .collect();
    if !unread.is_empty() {
        s.push_str(&format!(
            "\nNot read without administrator rights: {}\n",
            unread.join(", ")
        ));
    }
    s
}

/// The full text report.
pub fn text(a: &Analysis, tz: &Tz, o: &ReportOptions) -> String {
    let m = if o.mask {
        Masker::for_this_pc()
    } else {
        Masker::default()
    };
    let mut s = String::new();
    s.push_str("EventForge report\n=================\n\n");
    s.push_str(&format!(
        "Period: {} to {} ({} days)\nCreated: {}\n{}\n\n",
        timeutil::fmt_day(a.last_day - o.days + 1),
        timeutil::fmt_day(a.last_day),
        o.days,
        timeutil::fmt_datetime(a.now, tz),
        if o.mask {
            "Private details (user and computer names, personal folders) are masked."
        } else {
            "Private details are NOT masked."
        }
    ));
    s.push_str(&summary(a, tz, o));
    s.push_str("\nDetails\n-------\n");
    for g in groups_in_range(a, tz, o) {
        let i = latest(a, g);
        s.push_str(&format!(
            "\n[{}] {}\n",
            sev_word(g.severity),
            m.mask(&g.title)
        ));
        s.push_str(&format!(
            "  {}; last {}\n",
            analysis::repeat_line(g, tz, a.now),
            timeutil::fmt_datetime(g.last, tz)
        ));
        s.push_str(&format!("  What happened: {}\n", m.mask(&i.what)));
        if !i.cause.is_empty() {
            s.push_str(&format!("  Likely cause: {}\n", m.mask(&i.cause)));
        }
        if let Some(list) = changes_line(a, g, tz) {
            s.push_str(&format!(
                "  Installed in the three days before: {}\n",
                m.mask(&list)
            ));
        }
        if !i.steps.is_empty() {
            s.push_str("  What to do:\n");
            for (n, step) in i.steps.iter().enumerate() {
                s.push_str(&format!("    {}. {}\n", n + 1, m.mask(step)));
            }
        }
        if o.technical {
            if let Some(code) = &i.code {
                s.push_str(&format!(
                    "  Code: {}{}\n",
                    code,
                    i.code_name
                        .as_ref()
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default()
                ));
            }
            for (k, v) in i.tech.iter().take(12) {
                s.push_str(&format!("  {k}: {}\n", tech_value(&m, o, k, v)));
            }
        }
    }
    if o.technical && (!a.crash.dumps.is_empty() || !a.crash.settings.is_empty()) {
        s.push_str(&crate::crash::text::section_text(&a.crash, tz, &m));
    }
    let boots = boots_in_range(a, tz, o);
    if !boots.is_empty() {
        s.push_str("\nStartups\n--------\n");
        for b in boots.iter().take(20) {
            s.push_str(&format!(
                "  {}  previous end: {:<12} boot: {}\n",
                timeutil::fmt_datetime(b.time, tz),
                b.previous_end_kind.label(),
                b.boot_ms
                    .map(|ms| format!("{:.0} s", ms as f64 / 1000.0))
                    .unwrap_or_else(|| "-".into())
            ));
        }
    }
    s
}

/// The report page's style sheet (shared with the crash analysis report).
pub const CSS: &str = "body{font-family:'Segoe UI',system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 16px;color:#1b1f2a;background:#f6f7fb}h1{font-size:26px;margin:0}h2{font-size:18px;margin-top:28px}.muted{color:#5d6475}.card{background:#fff;border:1px solid #dde1ea;border-radius:12px;padding:14px 18px;margin:10px 0}.badge{display:inline-block;border-radius:10px;padding:2px 9px;font-size:12px;font-weight:600;color:#fff}.c{background:#e5484d}.w{background:#c98a00}.i{background:#2e9d68}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:5px 8px;border-bottom:1px solid #e6e9f0;font-size:14px;vertical-align:top}code,pre{font-family:Consolas,monospace;font-size:12.5px}pre{white-space:pre-wrap;background:#f1f3f8;padding:8px;border-radius:8px}";

fn h(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The HTML report: one self-contained page, no scripts, no external files.
pub fn html(a: &Analysis, tz: &Tz, o: &ReportOptions) -> String {
    let m = if o.mask {
        Masker::for_this_pc()
    } else {
        Masker::default()
    };
    let hl = analysis::headline(a, tz, o.days);
    let tone = match hl.tone {
        Some(Severity::Critical) => "#e5484d",
        Some(_) => "#d99a00",
        None => "#2e9d68",
    };
    let mut s = String::new();
    s.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>EventForge report</title><style>");
    s.push_str(CSS);
    s.push_str(".head{border-left:6px solid ");
    s.push_str(tone);
    s.push_str("}</style></head><body>");
    s.push_str(&format!(
        "<div class=\"card head\"><h1>{}</h1><p>{}</p><p class=\"muted\">EventForge report, {} to {} ({} days). Created {}. {}</p></div>",
        h(&hl.title),
        h(&m.mask(&hl.subtitle)),
        timeutil::fmt_day(a.last_day - o.days + 1),
        timeutil::fmt_day(a.last_day),
        o.days,
        timeutil::fmt_datetime(a.now, tz),
        if o.mask {
            "User and computer names and personal folders are masked."
        } else {
            "Private details are not masked."
        }
    ));
    s.push_str("<h2>At a glance</h2><div class=\"card\"><table>");
    for c in analysis::cards(a, tz, o.days) {
        let (badge, text) = match (c.count, c.worst) {
            (0, _) => (
                "<span class=\"badge i\">OK</span>".to_string(),
                c.card.all_clear().to_string(),
            ),
            (n, w) => {
                let cls = match w {
                    Some(Severity::Critical) => "c",
                    Some(Severity::Warning) => "w",
                    _ => "i",
                };
                (
                    format!("<span class=\"badge {cls}\">{n}</span>"),
                    c.top.map(|t| m.mask(&t)).unwrap_or_default(),
                )
            }
        };
        s.push_str(&format!(
            "<tr><td>{}</td><td>{badge}</td><td>{}</td></tr>",
            h(c.card.title()),
            h(&text)
        ));
    }
    s.push_str("</table></div>");
    let recent: Vec<&analysis::DayScore> =
        a.days.iter().rev().take(o.days.max(1) as usize).collect();
    if !recent.is_empty() {
        s.push_str("<h2>Stability per day (10 = no problems)</h2><div class=\"card\"><svg viewBox=\"0 0 600 90\" width=\"100%\" height=\"90\" role=\"img\" aria-label=\"stability chart\">");
        let n = recent.len();
        let w = 600.0 / n as f32;
        for (k, d) in recent.iter().rev().enumerate() {
            let bh = (d.score / 10.0 * 80.0).max(2.0);
            let color = if d.score >= 8.0 {
                "#2e9d68"
            } else if d.score >= 5.0 {
                "#d99a00"
            } else {
                "#e5484d"
            };
            s.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"2\" fill=\"{color}\"><title>{} {:.1}</title></rect>",
                k as f32 * w + 1.0,
                85.0 - bh,
                (w - 2.0).max(1.0),
                bh,
                timeutil::fmt_day_short(d.day),
                d.score
            ));
        }
        s.push_str("</svg></div>");
    }
    s.push_str("<h2>Problems</h2>");
    let groups = groups_in_range(a, tz, o);
    if groups.is_empty() {
        s.push_str("<div class=\"card\">Nothing to report.</div>");
    }
    for g in groups {
        let i = latest(a, g);
        let cls = match g.severity {
            Severity::Critical => "c",
            Severity::Warning => "w",
            Severity::Info => "i",
        };
        s.push_str(&format!(
            "<div class=\"card\"><span class=\"badge {cls}\">{}</span> <b>{}</b><div class=\"muted\">{}; last {}</div><p>{}</p>",
            g.severity.short(),
            h(&m.mask(&g.title)),
            h(&analysis::repeat_line(g, tz, a.now)),
            timeutil::fmt_datetime(g.last, tz),
            h(&m.mask(&i.what))
        ));
        if !i.cause.is_empty() {
            s.push_str(&format!(
                "<p><b>Likely cause.</b> {}</p>",
                h(&m.mask(&i.cause))
            ));
        }
        if let Some(list) = changes_line(a, g, tz) {
            s.push_str(&format!(
                "<p><b>Installed in the three days before.</b> {}</p>",
                h(&m.mask(&list))
            ));
        }
        if !i.steps.is_empty() {
            s.push_str("<ol>");
            for step in &i.steps {
                s.push_str(&format!("<li>{}</li>", h(&m.mask(step))));
            }
            s.push_str("</ol>");
        }
        if o.technical {
            s.push_str("<details><summary>Technical details</summary><table>");
            if let Some(code) = &i.code {
                s.push_str(&format!(
                    "<tr><th>Code</th><td><code>{}</code> {}</td></tr>",
                    h(code),
                    h(i.code_name.as_deref().unwrap_or(""))
                ));
            }
            for (k, v) in &i.tech {
                s.push_str(&format!(
                    "<tr><th>{}</th><td>{}</td></tr>",
                    h(k),
                    h(&tech_value(&m, o, k, v))
                ));
            }
            s.push_str("</table>");
            if !i.raw_message.is_empty() {
                s.push_str(&format!("<pre>{}</pre>", h(&m.mask(&i.raw_message))));
            }
            s.push_str("</details>");
        }
        s.push_str("</div>");
    }
    if o.technical && (!a.crash.dumps.is_empty() || !a.crash.settings.is_empty()) {
        s.push_str(&crate::crash::text::section_html(&a.crash, tz, &m));
    }
    let boots = boots_in_range(a, tz, o);
    if !boots.is_empty() {
        s.push_str("<h2>Startups and shutdowns</h2><div class=\"card\"><table><tr><th>Started</th><th>Startup took</th><th>How the session before ended</th></tr>");
        for b in boots.iter().take(30) {
            s.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}{}</td></tr>",
                timeutil::fmt_datetime(b.time, tz),
                b.boot_ms
                    .map(|ms| format!("{:.0} s", ms as f64 / 1000.0))
                    .unwrap_or_else(|| "-".into()),
                b.previous_end_kind.label(),
                b.reason
                    .as_ref()
                    .map(|r| format!(" ({})", h(&m.mask(r))))
                    .unwrap_or_default()
            ));
        }
        s.push_str("</table></div>");
    }
    if !a.apps.is_empty() {
        s.push_str("<h2>Apps that crashed or froze</h2><div class=\"card\"><table><tr><th>App</th><th>Crashes</th><th>Not responding</th></tr>");
        for app in a.apps.iter().take(15) {
            s.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                h(&m.mask(&app.name)),
                app.crashes,
                app.hangs
            ));
        }
        s.push_str("</table></div>");
    }
    if let Some(v) = &a.signin_failures {
        let n: u32 = v.iter().map(|d| d.1).sum();
        s.push_str(&format!(
            "<h2>Sign-in</h2><div class=\"card\">{n} failed sign-in {} recorded (only the count is shown).</div>",
            if n == 1 { "attempt was" } else { "attempts were" }
        ));
    }
    s.push_str("<h2>Sources</h2><div class=\"card\"><table>");
    for src in &a.sources {
        s.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            h(&src.name),
            h(&match &src.problem {
                Some(p) => p.clone(),
                None => format!("{} read", src.read),
            })
        ));
    }
    s.push_str("</table></div><p class=\"muted\">Made with EventForge by Zheer Khalid (zheer.dev). EventForge only reads the event logs.</p></body></html>");
    s
}

/// A text the user edited, as a simple self-contained web page.
pub fn html_of_text(text: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>EventForge report</title><style>{CSS}</style></head><body><div class=\"card\"><pre>{}</pre></div></body></html>",
        h(text)
    )
}

/// Kinds that the report counts as problems (not the minor "other" ones).
pub fn is_problem(kind: Kind) -> bool {
    kind.card().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> Masker {
        Masker::new(
            vec!["alex".into(), "Alex.Morgan".into()],
            vec!["DESKTOP-DEMO7".into()],
        )
    }

    #[test]
    fn masks_profile_paths_users_and_computer() {
        let m = masker();
        assert_eq!(
            m.mask("C:\\Users\\Alex\\Downloads\\setup.exe"),
            "C:\\Users\\<user>\\Downloads\\setup.exe"
        );
        assert_eq!(
            m.mask("c:\\users\\public\\x.txt"),
            "c:\\users\\public\\x.txt"
        );
        assert_eq!(
            m.mask("The process RuntimeBroker.exe has initiated the power off of computer DESKTOP-DEMO7 on behalf of user DESKTOP-DEMO7\\Alex"),
            "The process RuntimeBroker.exe has initiated the power off of computer <computer> on behalf of user <computer>\\<user>"
        );
        assert_eq!(
            m.mask("C:\\Users\\John Smith\\Downloads\\x.exe"),
            "C:\\Users\\<user>\\Downloads\\x.exe"
        );
        assert_eq!(
            m.mask("\"C:\\Users\\John Smith\" was opened"),
            "\"C:\\Users\\<user>\" was opened"
        );
        assert_eq!(
            m.mask("C:\\Users\\Sam was deleted, see D:\\x"),
            "C:\\Users\\<user> was deleted, see D:\\x"
        );
        assert_eq!(
            m.mask("on desktop-demo7.corp.example, now"),
            "on <computer>, now"
        );
        assert_eq!(m.mask("alexander stays"), "alexander stays");
        assert_eq!(m.mask("Signed in as Alex."), "Signed in as <user>.");
        assert_eq!(m.mask("NT AUTHORITY\\SYSTEM"), "NT AUTHORITY\\SYSTEM");
    }

    #[test]
    fn masks_sids_emails_and_other_profiles() {
        let m = Masker::default();
        assert_eq!(
            m.mask("User S-1-5-21-1004336348-1177238915-682003330-1001 failed"),
            "User <SID> failed"
        );
        assert_eq!(m.mask("SID S-1-5-18 stays"), "SID S-1-5-18 stays");
        assert_eq!(m.mask("mail (sam@example.org) now"), "mail (<email>) now");
        assert_eq!(m.mask("D:/Users/sam/file"), "D:/Users/<user>/file");
        assert_eq!(m.mask("CORP\\jdoe logged"), "CORP\\<user> logged");
        assert_eq!(m.mask("C:\\Windows\\System32"), "C:\\Windows\\System32");
    }

    #[test]
    fn masks_other_computers_in_network_paths() {
        let m = Masker::default();
        assert_eq!(
            m.mask(r"Dump files from: \\OFFICE-PC\ADMIN$\Minidump"),
            r"Dump files from: \\<computer>\ADMIN$\Minidump"
        );
        assert_eq!(
            m.mask(r"\\nas.example.lan\share\Users\sam\x.dmp"),
            r"\\<computer>\share\Users\<user>\x.dmp"
        );
        assert_eq!(m.mask(r"\\?\C:\Windows\x"), r"\\?\C:\Windows\x");
        assert_eq!(m.mask(r"\\.\PhysicalDrive0"), r"\\.\PhysicalDrive0");
        assert_eq!(m.mask(r"\\localhost\c$"), r"\\localhost\c$");
        assert_eq!(m.mask(r"a \\ b"), r"a \\ b");
        assert_eq!(m.mask(r"C:\\Windows\\x"), r"C:\\Windows\\x");
        assert_eq!(m.mask(r"(\\PC2\c$)"), r"(\\<computer>\c$)");
        // A crash report for another PC's share hides that PC's name.
        let r = crate::crash::CrashReport {
            folder: Some(r"\\OFFICE-PC\ADMIN$\Minidump".into()),
            ..Default::default()
        };
        let tz = Tz::Fixed(0);
        let t = crate::crash::text::standalone_text(&r, &tz, true);
        let h = crate::crash::text::standalone_html(&r, &tz, true);
        assert!(!t.contains("OFFICE-PC") && !h.contains("OFFICE-PC"), "{t}");
    }

    #[test]
    fn reports_mask_and_cover_the_demo() {
        let a = crate::demo::analysis(30);
        let tz = crate::demo::tz();
        let o = ReportOptions::default();
        let html = html(&a, &tz, &o);
        assert!(html.contains("<h2>Problems</h2>"));
        assert!(html.contains("Tunebox.exe"));
        assert!(!html.contains("\\Users\\Alex\\"), "profile path masked");
        assert!(!html.contains("<script"));
        let text = text(&a, &tz, &o);
        assert!(text.contains("What to do:"));
        assert!(text.contains("1. "));
        let sum = summary(&a, &tz, &ReportOptions { days: 7, ..o });
        assert!(
            sum.contains("need attention") || sum.contains("needs attention"),
            "{sum}"
        );
        assert!(sum.contains("Blue screens"));
    }
}
