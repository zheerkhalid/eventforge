//! Reading what Windows recorded: event logs (wevtapi), crash dump files and
//! reliability records (WMI). Nothing here writes to any log.

pub mod evt;
pub mod minidump;
pub mod reliability;

use crate::model::{CrashDump, RawEvent, SourceStatus};

/// What to read.
#[derive(Clone, Debug)]
pub struct ReadOptions {
    /// Read events at or after this time (UTC seconds).
    pub since: i64,
    /// Running as administrator: also read the logs that need it (Security
    /// sign-in failures, Diagnostics-Performance, crash dump files).
    pub elevated: bool,
    /// Safety cap on events per log.
    pub max_per_channel: usize,
}

impl Default for ReadOptions {
    fn default() -> Self {
        ReadOptions {
            since: 0,
            elevated: false,
            max_per_channel: 20_000,
        }
    }
}

/// Everything read in one pass.
#[derive(Clone, Debug, Default)]
pub struct ReadResult {
    pub events: Vec<RawEvent>,
    pub dumps: Vec<CrashDump>,
    /// Windows' own stability index samples (time, 1..10), when available.
    pub stability: Vec<(i64, f64)>,
    pub sources: Vec<SourceStatus>,
}

/// Reads every source. `progress` gets a short plain status line
/// ("Reading the System log…") as each source starts.
pub fn read_all(opts: &ReadOptions, progress: &dyn Fn(&str)) -> ReadResult {
    let mut out = ReadResult::default();
    let since = opts.since;
    // Crash dumps and reliability records (WMI, with COM set up on that
    // thread) are read on a second thread while the event logs are read here.
    let (logs, (dumps, dump_status), reliability) = std::thread::scope(|s| {
        let side = s.spawn(move || {
            // Every dump is read (the crash analysis looks at all of them);
            // only those in the period become problems.
            let dumps = minidump::scan_default(0);
            let reliability = reliability::read(since);
            (dumps, reliability)
        });
        let logs = evt::read_logs(opts, progress);
        progress("Reading crash dump files and reliability records…");
        let (dumps, reliability) = side.join().unwrap_or_else(|_| {
            let failed = |name: &str| SourceStatus {
                name: name.into(),
                problem: Some("Could not be read".into()),
                ..Default::default()
            };
            (
                (Vec::new(), failed("Crash dumps")),
                (Vec::new(), Vec::new(), failed("Reliability records")),
            )
        });
        (logs, dumps, reliability)
    });
    for (events, status) in logs {
        out.events.extend(events);
        out.sources.push(status);
    }
    out.dumps = dumps;
    out.sources.push(dump_status);
    let (records, stability, status) = reliability;
    out.events.extend(records);
    out.stability = stability;
    out.sources.push(status);
    out
}
