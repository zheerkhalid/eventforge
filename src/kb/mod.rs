//! The knowledge base: plain-language explanations of event IDs, blue-screen
//! (bug-check) codes, Windows Update error codes and app crash exception
//! codes. All wording is EventForge's own.
//!
//! Text fields may contain placeholders that `fill` replaces with values from
//! the event: `{app}`, `{module}`, `{service}`, `{device}`, `{driver}`,
//! `{update}`, `{code}`, `{disk}`, `{volume}`, `{program}`, `{seconds}`.
//! When a value is missing, a neutral phrase is used instead ("an app",
//! "a background service", …), so every text must read well both ways.

mod bugchecks;
mod codes;
pub mod drivers;
mod events;
pub mod params;

use crate::model::{same_provider, Kind, Severity};

/// An explained event: one provider and event ID.
#[derive(Debug)]
pub struct EventInfo {
    /// The provider name as Windows writes it. Several spellings may be given
    /// separated by `|` (e.g. `"Disk|Microsoft-Windows-Disk"`). Matching
    /// ignores case and a `Microsoft-Windows-` prefix.
    pub provider: &'static str,
    pub id: u32,
    pub kind: Kind,
    pub severity: Severity,
    /// Short plain title, e.g. "Windows restarted without shutting down properly".
    pub title: &'static str,
    /// What happened, one or two sentences.
    pub what: &'static str,
    /// The likely cause.
    pub cause: &'static str,
    /// Steps to fix, most useful first.
    pub steps: &'static [&'static str],
}

/// An explained blue-screen stop code.
#[derive(Debug)]
pub struct BugCheckInfo {
    pub code: u32,
    /// The symbolic name, e.g. "DRIVER_IRQL_NOT_LESS_OR_EQUAL".
    pub name: &'static str,
    /// Short plain title.
    pub title: &'static str,
    pub what: &'static str,
    pub cause: &'static str,
    pub steps: &'static [&'static str],
    /// Which bug-check parameter (1..=4) holds a code address inside the
    /// faulting driver, if any. Used to name the driver from a crash dump.
    pub address_param: Option<u8>,
    /// Points at hardware (memory, CPU, power, disk) more than software.
    pub hardware: bool,
}

/// An explained numeric error code (Windows Update / installer HRESULTs, or
/// app crash exception codes).
#[derive(Debug)]
pub struct CodeInfo {
    pub code: u32,
    /// The symbolic name if it has a well-known one, else "".
    pub name: &'static str,
    /// What it means, plainly.
    pub meaning: &'static str,
    pub steps: &'static [&'static str],
}

fn provider_matches(spec: &str, provider: &str) -> bool {
    spec.split('|').any(|p| same_provider(p, provider))
}

/// The explanation for an event, if the knowledge base has one.
pub fn event(provider: &str, id: u32) -> Option<&'static EventInfo> {
    events::EVENTS
        .iter()
        .find(|e| e.id == id && provider_matches(e.provider, provider))
}

/// The explanation for a stop code. The `0x1000_00xx` variants (the same
/// stop with extended parameters) map to their base code.
pub fn bugcheck(code: u32) -> Option<&'static BugCheckInfo> {
    let find = |c: u32| bugchecks::BUGCHECKS.iter().find(|b| b.code == c);
    find(code).or_else(|| {
        if code & 0xF000_0000 == 0x1000_0000 {
            find(code & 0x0FFF_FFFF)
        } else {
            None
        }
    })
}

/// The explanation for a Windows Update / setup / installer error code.
pub fn update_error(code: u32) -> Option<&'static CodeInfo> {
    codes::UPDATE_CODES.iter().find(|c| c.code == code)
}

/// The explanation for an app crash exception code (e.g. 0xC0000005).
pub fn exception(code: u32) -> Option<&'static CodeInfo> {
    codes::EXCEPTION_CODES.iter().find(|c| c.code == code)
}

pub fn all_events() -> &'static [EventInfo] {
    events::EVENTS
}

pub fn all_bugchecks() -> &'static [BugCheckInfo] {
    bugchecks::BUGCHECKS
}

pub fn all_update_codes() -> &'static [CodeInfo] {
    codes::UPDATE_CODES
}

pub fn all_exception_codes() -> &'static [CodeInfo] {
    codes::EXCEPTION_CODES
}

/// The neutral phrase used when a placeholder has no value.
pub fn placeholder_default(name: &str) -> &'static str {
    match name {
        "app" => "an app",
        "module" => "a part of the app",
        "service" => "a background service",
        "device" => "a device",
        "driver" => "a driver",
        "update" => "an update",
        "code" => "an error code",
        "disk" => "a disk",
        "volume" => "a drive",
        "program" => "a program",
        "seconds" => "some",
        _ => "something",
    }
}

/// Replaces `{name}` placeholders with `values`, or the neutral default.
pub fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close)
                if after[..close]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
                    && close > 0 =>
            {
                let name = &after[..close];
                let value = values
                    .iter()
                    .find(|(n, v)| *n == name && !v.trim().is_empty())
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_else(|| placeholder_default(name).to_string());
                out.push_str(&value);
                rest = &after[close + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    // A default phrase at the start of a sentence gets a capital letter.
    capitalize_sentences(&out)
}

fn capitalize_sentences(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // Capitalise the first letter of the text and of each sentence: after
    // ". ", "! " or "? " (a full stop inside "Viewer.exe" does not count).
    let mut start = true;
    let mut after_stop = false;
    for c in s.chars() {
        if start && c.is_alphabetic() {
            out.extend(c.to_uppercase());
            start = false;
            after_stop = false;
            continue;
        }
        if c.is_whitespace() {
            if after_stop {
                start = true;
            }
        } else {
            start = false;
            after_stop = matches!(c, '.' | '!' | '?');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_uses_values_and_defaults() {
        assert_eq!(
            fill("{app} stopped working.", &[("app", "Photo Viewer")]),
            "Photo Viewer stopped working."
        );
        assert_eq!(
            fill("{app} stopped working.", &[]),
            "An app stopped working."
        );
        assert_eq!(
            fill("{app} stopped working", &[("app", "Photo Viewer.exe")]),
            "Photo Viewer.exe stopped working"
        );
        assert_eq!(fill("Done. {app} failed", &[]), "Done. An app failed");
        assert_eq!(fill("Keep {x", &[]), "Keep {x");
        assert_eq!(fill("a {Weird} b", &[]), "A {Weird} b");
    }

    #[test]
    fn provider_aliases_and_prefix() {
        assert!(provider_matches("Disk|Microsoft-Windows-Disk", "disk"));
        assert!(provider_matches(
            "Microsoft-Windows-Kernel-Power",
            "Kernel-Power"
        ));
        assert!(!provider_matches("Disk", "Ntfs"));
    }

    #[test]
    fn extended_bugcheck_variants_map_to_base() {
        assert!(bugcheck(0x7E).is_some());
        assert_eq!(
            bugcheck(0x1000_007E).map(|b| b.code),
            bugcheck(0x7E).map(|b| b.code)
        );
    }
}
