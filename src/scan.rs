//! One full read: sources -> classification -> analysis.

use crate::analysis::{self, Analysis};
use crate::classify::{classify, classify_dump};
use crate::model::Classified;
use crate::sources::{self, ReadOptions};
use crate::timeutil::{self, Tz};

/// Reads the last `days` days of this PC's logs and explains them.
/// `progress` receives short status lines while it works.
pub fn scan(days: u32, tz: &Tz, progress: &dyn Fn(&str)) -> Analysis {
    let now = timeutil::now();
    let elevated = crate::sys::is_elevated();
    let first = tz.day_of(now) - days.max(1) as i32 + 1;
    // One extra day, so the first boot in range can be paired with the
    // shutdown before it.
    let since = tz.day_start(first) - 86_400;
    let opts = ReadOptions {
        since,
        elevated,
        ..Default::default()
    };
    let read = sources::read_all(&opts, progress);
    progress("Working out what caused each crash…");
    let dump_status = read
        .sources
        .iter()
        .find(|s| s.name == "Crash dumps")
        .cloned()
        .unwrap_or_default();
    let crash = crate::crash::for_this_pc(read.dumps, &dump_status, now);
    progress("Explaining what was found…");
    let classified = classify_all(&read.events, &crash.dumps);
    let mut a = analysis::build(
        classified,
        now,
        days,
        tz,
        read.sources,
        read.stability,
        elevated,
    );
    a.crash = crash;
    a
}

/// Classifies raw events and crash dumps.
pub fn classify_all(
    events: &[crate::model::RawEvent],
    dumps: &[crate::model::CrashDump],
) -> Vec<Classified> {
    let mut out: Vec<Classified> = events.iter().flat_map(classify).collect();
    out.extend(
        dumps
            .iter()
            .map(|d| Classified::Issue(Box::new(classify_dump(d)))),
    );
    out
}
