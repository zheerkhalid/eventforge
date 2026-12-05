//! The crash analysis as text and HTML: a section of the support report,
//! and the whole report written by `--crashes`.

use super::details::DriverDetails;
use super::dumpcfg::State;
use super::CrashReport;
use crate::kb;
use crate::model::CrashDump;
use crate::report::Masker;
use crate::timeutil::{self, Tz};

fn hex8(v: u32) -> String {
    format!("0x{v:08X}")
}

/// "DRIVER_IRQL_NOT_LESS_OR_EQUAL: a driver used memory it should not have"
pub fn stop_line(d: &CrashDump) -> String {
    match kb::bugcheck(d.bugcheck) {
        Some(b) => format!(
            "{} {} ({})",
            hex8(d.bugcheck),
            b.name,
            b.title.trim_end_matches('.')
        ),
        None => hex8(d.bugcheck),
    }
}

/// One line per parameter, with its meaning when known.
pub fn param_lines(d: &CrashDump) -> Vec<String> {
    let meanings = kb::params::meanings(d.bugcheck);
    d.params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut s = format!("{}. 0x{p:016X}", i + 1);
            if let Some(m) = meanings {
                s.push_str(&format!("  {}", m[i]));
            }
            if let Some(n) = kb::params::value_note(d.bugcheck, i, *p) {
                s.push_str(&format!(" ({n})"));
            }
            s
        })
        .collect()
}

/// "fakegpu.sys (Very likely)" or a plain sentence when none is named.
pub fn cause_line(d: &CrashDump) -> String {
    match (&d.driver, d.confidence) {
        (Some(n), Some(c)) => format!(
            "{} ({})",
            kb::drivers::describe(n),
            c.label().to_lowercase()
        ),
        _ if d.hardware => "Hardware rather than a driver".into(),
        _ => "No single driver".into(),
    }
}

/// When the dump says how long Windows had run: "3h 00m".
pub fn uptime(d: &CrashDump) -> Option<String> {
    d.uptime_secs.map(|s| timeutil::fmt_dur(s as i64))
}

/// "Version 1.2.3 · Example Devices · built 2024-10-04 · Signed".
pub fn driver_facts(det: &DriverDetails, tz: &Tz) -> String {
    let mut parts = Vec::new();
    if !det.version.is_empty() {
        parts.push(format!("version {}", det.version));
    }
    if !det.company.is_empty() {
        parts.push(det.company.clone());
    }
    if let Some(t) = det.link_date {
        parts.push(format!("built {}", timeutil::iso_date(tz.day_of(t))));
    } else if let Some(t) = det.file_date {
        parts.push(format!("file dated {}", timeutil::iso_date(tz.day_of(t))));
    }
    if det.path.is_some() {
        parts.push(det.signature.label().to_string());
    } else {
        parts.push("file not found on this PC".into());
    }
    let mut s = parts.join(", ");
    if let Some(first) = s.get(..1) {
        s = first.to_uppercase() + &s[1..];
    }
    s
}

/// Why some dump files are missing from the report ("2 dump files could
/// not be read"), unless the report already says administrator rights are
/// needed.
fn problem_note(r: &CrashReport) -> Option<String> {
    let p = r.problem.as_deref()?;
    if r.dumps.is_empty() && r.needs_admin {
        return None;
    }
    Some(if r.needs_admin {
        "some dump files need administrator rights to read".to_string()
    } else {
        p.to_string()
    })
}

/// The crash section as plain text.
pub fn section_text(r: &CrashReport, tz: &Tz, m: &Masker) -> String {
    let mut s = String::new();
    s.push_str("\nCrash dump analysis\n-------------------\n");
    if let Some(f) = &r.folder {
        s.push_str(&format!("Dump files from: {}\n", m.mask(f)));
    }
    if r.dumps.is_empty() {
        s.push_str(&format!(
            "No crash dump files were found{}.\n",
            if r.needs_admin {
                " (reading them needs administrator rights)"
            } else {
                ""
            }
        ));
    } else {
        let c = &r.conclusion;
        s.push_str(&format!("Conclusion: {}\n", c.headline));
        for l in &c.lines {
            s.push_str(&format!("  - {}\n", m.mask(l)));
        }
    }
    if let Some(p) = problem_note(r) {
        s.push_str(&format!("Note: {p}.\n"));
    }
    if !r.settings.is_empty() {
        s.push_str("\nCrash dump settings:\n");
        for c in &r.settings {
            let mark = match c.state {
                State::Good => "OK  ",
                State::Warn => "WARN",
                State::Bad => "BAD ",
            };
            s.push_str(&format!("  [{mark}] {}: {}\n", c.title, m.mask(&c.detail)));
        }
    }
    for d in &r.dumps {
        let t = d.crash_time.unwrap_or(d.file_time);
        s.push_str(&format!(
            "\n{} {}  ({}, {})\n",
            if d.live { "Recovered problem" } else { "Crash" },
            timeutil::fmt_datetime(t, tz),
            m.mask(&d.file),
            d.dump_type
        ));
        s.push_str(&format!("  Stop code: {}\n", stop_line(d)));
        s.push_str(&format!("  Likely cause: {}\n", cause_line(d)));
        if !d.driver_note.is_empty() {
            s.push_str(&format!("  Why: {}\n", d.driver_note));
        }
        if d.driver.is_some() && !d.suspects.is_empty() {
            s.push_str(&format!("  Also active: {}\n", d.suspects.join(", ")));
        }
        if let Some(u) = uptime(d) {
            s.push_str(&format!("  Windows had been running for {u}\n"));
        }
        s.push_str("  Parameters:\n");
        for l in param_lines(d) {
            s.push_str(&format!("    {l}\n"));
        }
        if !d.depth.is_empty() {
            s.push_str(&format!("  Read: {}\n", d.depth));
        }
    }
    if !r.details.is_empty() {
        s.push_str("\nDrivers involved:\n");
        for det in &r.details {
            s.push_str(&format!("  {}: {}\n", det.name, m.mask(&det.what())));
            s.push_str(&format!("    {}\n", m.mask(&driver_facts(det, tz))));
            if let Some(p) = &det.path {
                s.push_str(&format!("    {}\n", m.mask(p)));
            }
            if let Some(k) = kb::drivers::known(&det.name) {
                s.push_str(&format!("    To update: {}\n", k.update));
            }
        }
    }
    if !r.system.is_empty() {
        s.push_str("\nThis PC:\n");
        for (k, v) in &r.system {
            s.push_str(&format!("  {k}: {}\n", m.mask(v)));
        }
    }
    s
}

fn h(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The crash section as HTML (for the support report page).
pub fn section_html(r: &CrashReport, tz: &Tz, m: &Masker) -> String {
    let mut s = String::from("<h2>Crash dump analysis</h2>");
    if let Some(f) = &r.folder {
        s.push_str(&format!(
            "<p class=\"muted\">Dump files from {}</p>",
            h(&m.mask(f))
        ));
    }
    s.push_str("<div class=\"card\">");
    if r.dumps.is_empty() {
        s.push_str(&format!(
            "No crash dump files were found{}.",
            if r.needs_admin {
                " (reading them needs administrator rights)"
            } else {
                ""
            }
        ));
    } else {
        s.push_str(&format!("<b>{}</b><ul>", h(&r.conclusion.headline)));
        for l in &r.conclusion.lines {
            s.push_str(&format!("<li>{}</li>", h(&m.mask(l))));
        }
        s.push_str("</ul>");
    }
    if let Some(p) = problem_note(r) {
        s.push_str(&format!("<p class=\"muted\">Note: {}.</p>", h(&p)));
    }
    s.push_str("</div>");
    if !r.settings.is_empty() {
        s.push_str("<div class=\"card\"><b>Is Windows set to save crash information?</b><table>");
        for c in &r.settings {
            let (cls, word) = match c.state {
                State::Good => ("i", "OK"),
                State::Warn => ("w", "Check"),
                State::Bad => ("c", "Problem"),
            };
            s.push_str(&format!(
                "<tr><td><span class=\"badge {cls}\">{word}</span></td><td><b>{}</b><br>{}</td></tr>",
                h(&c.title),
                h(&m.mask(&c.detail))
            ));
        }
        s.push_str("</table></div>");
    }
    if !r.dumps.is_empty() {
        s.push_str("<div class=\"card\"><table><tr><th>When</th><th>Stop code</th><th>Likely cause</th><th>Dump</th></tr>");
        for d in &r.dumps {
            let t = d.crash_time.unwrap_or(d.file_time);
            s.push_str(&format!(
                "<tr><td>{}{}</td><td><code>{}</code><br>{}</td><td>{}<br><span class=\"muted\">{}</span></td><td>{}<br><span class=\"muted\">{}</span></td></tr>",
                timeutil::fmt_datetime(t, tz),
                if d.live { "<br><span class=\"muted\">recovered, no blue screen</span>" } else { "" },
                h(&hex8(d.bugcheck)),
                h(kb::bugcheck(d.bugcheck).map(|b| b.name).unwrap_or("")),
                h(&cause_line(d)),
                h(&d.driver_note),
                h(&m.mask(&d.file)),
                h(&d.dump_type),
            ));
        }
        s.push_str("</table>");
        s.push_str("<details><summary>Stop code parameters</summary>");
        for d in &r.dumps {
            s.push_str(&format!(
                "<p><b>{}</b> {}</p><pre>",
                h(&m.mask(&d.file)),
                h(&stop_line(d))
            ));
            for l in param_lines(d) {
                s.push_str(&h(&l));
                s.push('\n');
            }
            s.push_str("</pre>");
        }
        s.push_str("</details></div>");
    }
    if !r.details.is_empty() {
        s.push_str("<div class=\"card\"><b>Drivers involved</b><table>");
        for det in &r.details {
            s.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}<br><span class=\"muted\">{}</span>{}</td></tr>",
                h(&det.name),
                h(&m.mask(&det.what())),
                h(&m.mask(&driver_facts(det, tz))),
                kb::drivers::known(&det.name)
                    .map(|k| format!("<br>To update: {}", h(k.update)))
                    .unwrap_or_default()
            ));
        }
        s.push_str("</table></div>");
    }
    if !r.system.is_empty() {
        s.push_str("<div class=\"card\"><b>This PC</b><table>");
        for (k, v) in &r.system {
            s.push_str(&format!(
                "<tr><th>{}</th><td>{}</td></tr>",
                h(k),
                h(&m.mask(v))
            ));
        }
        s.push_str("</table></div>");
    }
    s
}

/// The `--crashes` report on its own.
pub fn standalone_text(r: &CrashReport, tz: &Tz, mask: bool) -> String {
    let m = if mask {
        Masker::for_this_pc()
    } else {
        Masker::default()
    };
    let mut s = String::from("EventForge crash analysis\n=========================\n");
    s.push_str(&format!(
        "Created: {}\n{}\n",
        timeutil::fmt_datetime(r.made, tz),
        if mask {
            "Private details (user and computer names, personal folders) are masked."
        } else {
            "Private details are NOT masked."
        }
    ));
    s.push_str(&section_text(r, tz, &m));
    s
}

pub fn standalone_html(r: &CrashReport, tz: &Tz, mask: bool) -> String {
    let m = if mask {
        Masker::for_this_pc()
    } else {
        Masker::default()
    };
    let mut s = String::from("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>EventForge crash analysis</title><style>");
    s.push_str(crate::report::CSS);
    s.push_str("</style></head><body>");
    s.push_str(&format!(
        "<div class=\"card\"><h1>Crash analysis</h1><p class=\"muted\">Made by EventForge on {}. {}</p></div>",
        timeutil::fmt_datetime(r.made, tz),
        if mask { "User and computer names and personal folders are masked." } else { "Private details are not masked." }
    ));
    s.push_str(&section_html(r, tz, &m));
    s.push_str("<p class=\"muted\">Made with EventForge by Zheer Khalid (zheer.dev). Crash dumps were only read.</p></body></html>");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash::details::Signature;
    use crate::model::Confidence;

    fn report() -> CrashReport {
        let d = CrashDump {
            file: "112426-1-01.dmp".into(),
            crash_time: Some(1_795_534_200),
            bugcheck: 0xD1,
            params: [0x28, 2, 1, 0xFFFF_F800_2000_0400],
            dump_type: "Small memory dump".into(),
            driver: Some("fakegpu.sys".into()),
            confidence: Some(Confidence::High),
            driver_note: "The code address is inside fakegpu.sys.".into(),
            suspects: vec!["fakenet.sys".into()],
            uptime_secs: Some(3 * 3600),
            ..Default::default()
        };
        let dumps = vec![d];
        let details = vec![DriverDetails {
            name: "fakegpu.sys".into(),
            path: Some(r"C:\Users\Alex\Tools\fakegpu.sys".into()),
            description: "Fake Graphics".into(),
            company: "Example Devices".into(),
            version: "1.2.3".into(),
            signature: Signature::NotSigned,
            link_date: Some(1_700_000_000),
            ..Default::default()
        }];
        let conclusion = crate::crash::conclusion::conclude(&dumps, &details, 1_800_000_000);
        CrashReport {
            dumps,
            details,
            settings: crate::crash::dumpcfg::evaluate(&crate::crash::dumpcfg::DumpConfig {
                dump_kind: Some(0),
                ..Default::default()
            }),
            system: vec![("PC".into(), "Example Computers Model 7".into())],
            conclusion,
            made: 1_800_000_000,
            ..Default::default()
        }
    }

    #[test]
    fn text_section_has_everything() {
        let tz = Tz::Fixed(0);
        let m = Masker::new(vec!["Alex".into()], vec![]);
        let s = section_text(&report(), &tz, &m);
        assert!(s.contains("Conclusion: The crash points at fakegpu.sys"));
        assert!(s.contains("[BAD ] Windows is set not to save crash information"));
        assert!(s.contains("DRIVER_IRQL_NOT_LESS_OR_EQUAL"));
        assert!(s.contains("fakegpu.sys (very likely)"));
        assert!(s.contains("Also active: fakenet.sys"));
        assert!(s.contains("3. 0x0000000000000001  What it tried: 0 = read, 1 = write, 8 = run code (it tried to write)"));
        assert!(s.contains("Windows had been running for 3h 00m"));
        assert!(s.contains("Version 1.2.3, Example Devices, built 2023-11-14, Not signed"));
        assert!(s.contains(r"C:\Users\<user>\Tools"), "{s}");
        assert!(!s.contains("Alex"));
    }

    #[test]
    fn unreadable_dumps_are_mentioned() {
        let tz = Tz::Fixed(0);
        let m = Masker::default();
        let mut r = report();
        r.problem = Some("2 dump files could not be read".into());
        assert!(section_text(&r, &tz, &m).contains("Note: 2 dump files could not be read."));
        assert!(section_html(&r, &tz, &m).contains("Note: 2 dump files could not be read."));
        // A folder whose only dump is damaged says so too.
        r.dumps.clear();
        assert!(section_text(&r, &tz, &m).contains("could not be read"));
        // "Needs administrator" with nothing read is already said once.
        r.problem = Some("Needs administrator".into());
        r.needs_admin = true;
        let s = section_text(&r, &tz, &m);
        assert!(!s.contains("Note:") && s.contains("needs administrator rights"));
    }

    #[test]
    fn html_is_escaped_and_masked() {
        let tz = Tz::Fixed(0);
        let mut r = report();
        r.dumps[0].file = "<b>.dmp".into();
        let s = standalone_html(&r, &tz, false);
        assert!(s.contains("&lt;b&gt;.dmp"));
        assert!(!s.contains("<script"));
        assert!(s.contains("Drivers involved"));
        let t = standalone_text(&r, &tz, true);
        assert!(t.starts_with("EventForge crash analysis"));
    }
}
