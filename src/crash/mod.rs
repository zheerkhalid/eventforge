//! Crash dump analysis without the Windows debugging tools: reads small,
//! kernel, complete and live kernel dumps, finds the likely cause of each
//! crash from the stop code, the crash address and the crashing task's
//! stack, looks up the drivers involved on this PC, checks whether Windows
//! is set up to save crash information, and sums it all up.

pub mod conclusion;
pub mod details;
pub mod dumpcfg;
#[cfg(test)]
mod fuzz_tests;
pub mod kernel;
pub mod mem;
pub mod parse;
pub mod synth;
pub mod sysinfo;
pub mod text;
pub mod verdict;

use crate::kb::drivers;
use crate::model::{CrashDump, SourceStatus};
use conclusion::Conclusion;
use details::DriverDetails;
use std::path::Path;

/// Everything the crash analysis page and report show.
#[derive(Clone, Debug, Default)]
pub struct CrashReport {
    /// Newest first.
    pub dumps: Vec<CrashDump>,
    /// Details of every driver named as a cause or suspect.
    pub details: Vec<DriverDetails>,
    /// The crash dump settings check (only for this PC).
    pub settings: Vec<dumpcfg::Check>,
    /// Make, model, Windows version… (only for this PC).
    pub system: Vec<(String, String)>,
    pub conclusion: Conclusion,
    /// Where the dumps came from when not this PC's own folders.
    pub folder: Option<String>,
    /// Why some dumps could not be read ("Needs administrator", …).
    pub problem: Option<String>,
    pub needs_admin: bool,
    /// When this was made (UTC seconds).
    pub made: i64,
}

impl CrashReport {
    pub fn details(&self, name: &str) -> Option<&DriverDetails> {
        self.details
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
    }

    /// The same report without the parts that describe this PC (used when
    /// the dumps come from somewhere else).
    pub fn is_this_pc(&self) -> bool {
        self.folder.is_none()
    }
}

/// Names worth looking up: drivers that are not Windows' own and appear as
/// the crash address or on a stack.
fn candidate_names(dumps: &[CrashDump]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in dumps {
        for n in d.fault_module.iter().chain(d.stack_modules.iter()) {
            if !drivers::is_windows(n) && !out.iter().any(|o| o.eq_ignore_ascii_case(n)) {
                out.push(n.clone());
            }
        }
    }
    out.truncate(48);
    out
}

/// Makes the verdict for every dump. With `local` the drivers are looked up
/// on this PC (version, maker, signature), and a file whose maker is
/// Microsoft counts as part of Windows.
pub fn analyze(
    mut dumps: Vec<CrashDump>,
    local: bool,
    now: i64,
) -> (Vec<CrashDump>, Vec<DriverDetails>) {
    let names = candidate_names(&dumps);
    let mut details = if local {
        details::lookup(&names)
    } else {
        names
            .iter()
            .map(|n| DriverDetails {
                name: n.clone(),
                ..Default::default()
            })
            .collect()
    };
    for det in &mut details {
        let ts = dumps
            .iter()
            .flat_map(|d| d.modules.iter())
            .find(|m| m.name.eq_ignore_ascii_case(&det.name))
            .map(|m| m.timestamp);
        det.link_date = ts.and_then(|t| details::plausible_link_date(t, now));
    }
    let microsoft: Vec<String> = details
        .iter()
        .filter(|d| d.microsoft())
        .map(|d| d.name.to_ascii_lowercase())
        .collect();
    let is_windows =
        |n: &str| drivers::is_windows(n) || microsoft.contains(&n.to_ascii_lowercase());
    for d in &mut dumps {
        verdict::decide(d, &is_windows);
    }
    details.retain(|det| {
        dumps.iter().any(|d| {
            d.driver
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(&det.name))
                || d.suspects.iter().any(|s| s.eq_ignore_ascii_case(&det.name))
        })
    });
    (dumps, details)
}

/// The crash report for this PC, from dumps already read.
pub fn for_this_pc(dumps: Vec<CrashDump>, status: &SourceStatus, now: i64) -> CrashReport {
    let (dumps, details) = analyze(dumps, true, now);
    let conclusion = conclusion::conclude(&dumps, &details, now);
    CrashReport {
        dumps,
        details,
        settings: dumpcfg::evaluate(&dumpcfg::read()),
        system: sysinfo::read(),
        conclusion,
        folder: None,
        problem: status.problem.clone(),
        needs_admin: status.needs_admin,
        made: now,
    }
}

/// The crash report for a folder or a single dump file (from this PC, a
/// copy, or another PC's shared folder).
pub fn for_path(path: &Path, now: i64) -> CrashReport {
    let (dumps, status) = crate::sources::minidump::scan_path(path);
    let (dumps, details) = analyze(dumps, false, now);
    let conclusion = conclusion::conclude(&dumps, &details, now);
    CrashReport {
        dumps,
        details,
        conclusion,
        folder: Some(path.to_string_lossy().into_owned()),
        problem: status.problem,
        needs_admin: status.needs_admin,
        made: now,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash::synth::{triage, DRIVERS};
    use crate::model::Confidence;

    #[test]
    fn analyze_without_looking_up_files() {
        let a = parse::read_bytes(&triage(
            0xD1,
            [0, 2, 0, 0xFFFF_F800_2000_0400],
            DRIVERS,
            &[0xFFFF_F800_1000_0010],
        ))
        .unwrap();
        let b = parse::read_bytes(&triage(
            0x133,
            [0; 4],
            DRIVERS,
            &[0xFFFF_F800_2000_0010, 0xFFFF_F800_2000_0020],
        ))
        .unwrap();
        let (dumps, details) = analyze(vec![a, b], false, 1_800_000_000);
        assert_eq!(dumps[0].driver.as_deref(), Some("fakegpu.sys"));
        assert_eq!(dumps[0].confidence, Some(Confidence::High));
        assert_eq!(dumps[0].suspects, ["fakenet.sys"]);
        assert_eq!(dumps[1].driver.as_deref(), Some("fakegpu.sys"));
        assert_eq!(dumps[1].confidence, Some(Confidence::Medium));
        let names: Vec<&str> = details.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["fakegpu.sys", "fakenet.sys"]);
        // The build date comes from the dump's driver list.
        assert_eq!(details[0].link_date, Some(0x6700_0003));
        let c = conclusion::conclude(&dumps, &details, 1_800_000_000);
        assert_eq!(c.headline, "2 of 2 crashes point at fakegpu.sys");
    }
}
