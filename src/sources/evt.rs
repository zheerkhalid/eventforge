//! Event logs through the Windows Event Log API (wevtapi): EvtQuery,
//! EvtNext, EvtRender (XML) and EvtFormatMessage. Read only.

use std::collections::HashMap;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_INVALID_QUERY,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT,
};
use windows::Win32::System::EventLog::{
    EvtClose, EvtCreateRenderContext, EvtFormatMessage, EvtFormatMessageEvent, EvtNext,
    EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem, EvtRenderEventValues,
    EvtRenderEventXml, EvtSystemEventID, EvtSystemEventRecordId, EvtSystemLevel,
    EvtSystemProviderName, EvtSystemTimeCreated, EvtVarTypeByte, EvtVarTypeFileTime,
    EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt64, EVT_HANDLE, EVT_VARIANT,
};

use super::ReadOptions;
use crate::model::{RawEvent, SourceStatus};

/// Longest message kept, in characters.
const MAX_MESSAGE: usize = 8 * 1024;

/// The logs read on every scan, with a plain name for progress lines.
const LOGS: &[(&str, &str)] = &[
    ("System", "the System log"),
    ("Application", "the Application log"),
    ("Setup", "the Setup log"),
    (
        "Microsoft-Windows-WindowsUpdateClient/Operational",
        "the Windows Update log",
    ),
    (
        "Microsoft-Windows-Kernel-PnP/Configuration",
        "the device setup log",
    ),
    (
        "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
        "the driver framework log",
    ),
    (
        "Microsoft-Windows-Windows Defender/Operational",
        "the Microsoft Defender log",
    ),
    (
        "Microsoft-Windows-Kernel-WHEA/Errors",
        "the hardware error log",
    ),
    (
        "Microsoft-Windows-StorageSpaces-Driver/Operational",
        "the Storage Spaces log",
    ),
    ("Microsoft-Windows-Ntfs/Operational", "the NTFS disk log"),
    ("Microsoft-Windows-PrintService/Admin", "the printing log"),
    (
        "Microsoft-Windows-AppXDeploymentServer/Operational",
        "the app installation log",
    ),
    (
        "Microsoft-Windows-Diagnostics-Performance/Operational",
        "the startup and shutdown times log",
    ),
];

/// Reads the System, Application, Setup and selected operational logs.
/// One entry per log tried.
pub fn read_logs(
    opts: &ReadOptions,
    progress: &dyn Fn(&str),
) -> Vec<(Vec<RawEvent>, SourceStatus)> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Mutex};

    let since = iso_time(opts.since);
    let time_query = format!("*[System[TimeCreated[@SystemTime>='{since}']]]");
    let security_query =
        format!("*[System[(EventID=4625) and TimeCreated[@SystemTime>='{since}']]]");
    // (channel, progress line, query, mode)
    let mut jobs: Vec<(&str, String, &str, Mode)> = LOGS
        .iter()
        .map(|(channel, label)| {
            (
                *channel,
                format!("Reading {label}…"),
                time_query.as_str(),
                Mode::Full,
            )
        })
        .collect();
    if opts.elevated {
        jobs.push((
            "Security",
            "Reading failed sign-ins from the Security log…".into(),
            security_query.as_str(),
            Mode::CountOnly,
        ));
    }

    // A few workers, each with its own render context, take logs in order.
    // Progress lines go back to this thread (the callback stays here).
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<LogResult>>> = Mutex::new(vec![None; jobs.len()]);
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(jobs.len()) {
            let tx = tx.clone();
            let (jobs, next, results) = (&jobs, &next, &results);
            s.spawn(move || {
                let mut reader = Reader::new();
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some((channel, label, query, mode)) = jobs.get(i) else {
                        break;
                    };
                    let _ = tx.send(label.clone());
                    let result = match &mut reader {
                        Ok(r) => r.read(channel, query, true, opts.max_per_channel, *mode),
                        Err(e) => Err(e.clone()),
                    };
                    if let Ok(mut all) = results.lock() {
                        all[i] = Some(status_of(channel, result));
                    }
                }
            });
        }
        drop(tx);
        for line in rx {
            progress(&line);
        }
    });
    let results = results.into_inner().unwrap_or_default();
    jobs.iter()
        .zip(results)
        .map(|((channel, ..), r)| {
            r.unwrap_or_else(|| {
                (
                    Vec::new(),
                    SourceStatus {
                        name: channel.to_string(),
                        problem: Some("Could not be read".into()),
                        ..Default::default()
                    },
                )
            })
        })
        .collect()
}

/// What reading one log gave.
type LogResult = (Vec<RawEvent>, SourceStatus);

/// Logs read at the same time.
const WORKERS: usize = 2;

/// Events in `channel` logged after `since` (UTC seconds), filtered by
/// [`crate::classify::wanted`], oldest first, with messages and XML.
pub fn query_since(channel: &str, since: i64, max: usize) -> Result<Vec<RawEvent>, String> {
    let mut reader = Reader::new().map_err(|e| plain_error(&e))?;
    let query = format!(
        "*[System[TimeCreated[@SystemTime>='{}']]]",
        iso_time(since.saturating_add(1))
    );
    reader
        .read(channel, &query, false, max, Mode::Full)
        .map_err(|e| plain_error(&e))
}

fn status_of(
    channel: &str,
    result: windows::core::Result<Vec<RawEvent>>,
) -> (Vec<RawEvent>, SourceStatus) {
    let mut status = SourceStatus {
        name: channel.to_string(),
        ..Default::default()
    };
    match result {
        Ok(events) => {
            status.read = events.len();
            (events, status)
        }
        Err(e) => {
            if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                status.problem = Some("Needs administrator".into());
                status.needs_admin = true;
            } else if e.code() == ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult() {
                status.problem = Some("Not present on this PC".into());
            } else {
                status.problem = Some(plain_error(&e));
            }
            (Vec::new(), status)
        }
    }
}

/// A short plain description of a Windows error.
fn plain_error(e: &windows::core::Error) -> String {
    let code = e.code();
    if code == ERROR_ACCESS_DENIED.to_hresult() {
        return "Needs administrator".into();
    }
    if code == ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult() {
        return "Not present on this PC".into();
    }
    if code == ERROR_EVT_INVALID_QUERY.to_hresult() {
        return "Windows did not accept the query".into();
    }
    let msg = e.message().trim().trim_end_matches('.').to_string();
    let msg: String = msg.chars().take(120).collect();
    if msg.is_empty() {
        format!("Could not be read (error 0x{:08X})", code.0 as u32)
    } else {
        format!("Could not be read: {msg} (0x{:08X})", code.0 as u32)
    }
}

/// An event log handle, closed when dropped.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle came from wevtapi and is closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Render XML and message for wanted events.
    Full,
    /// Provider, ID, level, time and record only (Security sign-in failures).
    CountOnly,
}

/// The cheap values every event has.
#[derive(Default)]
struct SystemValues {
    provider: String,
    id: u32,
    level: u8,
    time: i64,
    record_id: u64,
}

struct Reader {
    system_ctx: Handle,
    publishers: HashMap<String, Option<Handle>>,
    values: Vec<u64>,
    text: Vec<u16>,
}

impl Reader {
    fn new() -> windows::core::Result<Reader> {
        // SAFETY: plain wevtapi call; the handle is owned by `Handle`.
        let ctx = unsafe { EvtCreateRenderContext(None, EvtRenderContextSystem.0)? };
        Ok(Reader {
            system_ctx: Handle(ctx),
            publishers: HashMap::new(),
            values: vec![0u64; 512],
            text: vec![0u16; 4096],
        })
    }

    fn read(
        &mut self,
        channel: &str,
        query: &str,
        newest_first: bool,
        max: usize,
        mode: Mode,
    ) -> windows::core::Result<Vec<RawEvent>> {
        let channel_w = wide(channel);
        let query_w = wide(query);
        let direction = if newest_first {
            EvtQueryReverseDirection.0
        } else {
            EvtQueryForwardDirection.0
        };
        // SAFETY: both strings are NUL-terminated and outlive the call.
        let results = Handle(unsafe {
            EvtQuery(
                EVT_HANDLE::default(),
                PCWSTR(channel_w.as_ptr()),
                PCWSTR(query_w.as_ptr()),
                EvtQueryChannelPath.0 | direction,
            )?
        });
        let mut out = Vec::new();
        let mut batch = [0isize; 64];
        'outer: loop {
            let mut returned = 0u32;
            // SAFETY: `batch` receives up to 64 event handles, each closed below.
            let next = unsafe { EvtNext(results.0, &mut batch, 10_000, 0, &mut returned) };
            if let Err(e) = next {
                if e.code() == ERROR_NO_MORE_ITEMS.to_hresult()
                    || e.code() == ERROR_TIMEOUT.to_hresult()
                {
                    break;
                }
                if out.is_empty() {
                    return Err(e);
                }
                break;
            }
            let handles: Vec<Handle> = batch[..returned as usize]
                .iter()
                .map(|h| Handle(EVT_HANDLE(*h)))
                .collect();
            if handles.is_empty() {
                break;
            }
            for ev in &handles {
                if out.len() >= max {
                    break 'outer;
                }
                if let Some(raw) = self.event(ev, channel, mode) {
                    out.push(raw);
                }
            }
        }
        Ok(out)
    }

    /// One event: cheap values first, the full XML and message only if wanted.
    fn event(&mut self, ev: &Handle, channel: &str, mode: Mode) -> Option<RawEvent> {
        let sys = self.system_values(ev)?;
        if mode == Mode::CountOnly {
            return Some(RawEvent {
                channel: channel.to_string(),
                provider: sys.provider,
                event_id: sys.id,
                level: sys.level,
                time: sys.time,
                record_id: sys.record_id,
                ..Default::default()
            });
        }
        if !crate::classify::wanted(&sys.provider, sys.id, sys.level) {
            return None;
        }
        let xml = self.render_xml(ev)?;
        let mut raw = parse_event_xml(&xml).unwrap_or_default();
        // The system values are authoritative when the XML lacks them.
        if raw.provider.is_empty() {
            raw.provider = sys.provider.clone();
        }
        if raw.event_id == 0 {
            raw.event_id = sys.id;
        }
        if raw.time == 0 {
            raw.time = sys.time;
        }
        if raw.record_id == 0 {
            raw.record_id = sys.record_id;
        }
        if raw.level == 0 {
            raw.level = sys.level;
        }
        if raw.channel.is_empty() {
            raw.channel = channel.to_string();
        }
        raw.message = self.message(ev, &sys.provider);
        raw.xml = xml;
        Some(raw)
    }

    fn system_values(&mut self, ev: &Handle) -> Option<SystemValues> {
        let mut used = 0u32;
        let mut count = 0u32;
        for _ in 0..2 {
            let size = (self.values.len() * 8) as u32;
            // SAFETY: the buffer is `size` bytes, 8-byte aligned for EVT_VARIANT.
            let r = unsafe {
                EvtRender(
                    self.system_ctx.0,
                    ev.0,
                    EvtRenderEventValues.0,
                    size,
                    Some(self.values.as_mut_ptr().cast()),
                    &mut used,
                    &mut count,
                )
            };
            match r {
                Ok(()) => {
                    let n = count as usize;
                    let need = n * std::mem::size_of::<EVT_VARIANT>();
                    if need > self.values.len() * 8 {
                        return None;
                    }
                    // SAFETY: EvtRender wrote `count` EVT_VARIANTs at the start
                    // of the buffer; pointers inside point into the same buffer.
                    let vals: &[EVT_VARIANT] =
                        unsafe { std::slice::from_raw_parts(self.values.as_ptr().cast(), n) };
                    return Some(unsafe { system_from_variants(vals) });
                }
                Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    self.values.resize((used as usize).div_ceil(8) + 8, 0);
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn render_xml(&mut self, ev: &Handle) -> Option<String> {
        let mut used = 0u32;
        let mut count = 0u32;
        for _ in 0..2 {
            let size = (self.text.len() * 2) as u32;
            // SAFETY: the buffer holds `size` bytes.
            let r = unsafe {
                EvtRender(
                    EVT_HANDLE::default(),
                    ev.0,
                    EvtRenderEventXml.0,
                    size,
                    Some(self.text.as_mut_ptr().cast()),
                    &mut used,
                    &mut count,
                )
            };
            match r {
                Ok(()) => {
                    let n = (used as usize / 2).min(self.text.len());
                    return Some(from_wide(&self.text[..n]));
                }
                Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    if used as usize > 16 * 1024 * 1024 {
                        return None;
                    }
                    self.text.resize(used as usize / 2 + 16, 0);
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn message(&mut self, ev: &Handle, provider: &str) -> String {
        if !self.publishers.contains_key(provider) {
            let w = wide(provider);
            // SAFETY: `w` is NUL-terminated; the handle is owned by `Handle`.
            let h = unsafe {
                EvtOpenPublisherMetadata(
                    EVT_HANDLE::default(),
                    PCWSTR(w.as_ptr()),
                    PCWSTR::null(),
                    0,
                    0,
                )
            }
            .ok()
            .map(Handle);
            self.publishers.insert(provider.to_string(), h);
        }
        let Some(Some(meta)) = self.publishers.get(provider) else {
            return String::new();
        };
        let meta = meta.0;
        let mut used = 0u32;
        for _ in 0..2 {
            // SAFETY: the buffer is passed as a slice with its length.
            let r = unsafe {
                EvtFormatMessage(
                    meta,
                    ev.0,
                    0,
                    None,
                    EvtFormatMessageEvent.0,
                    Some(&mut self.text[..]),
                    &mut used,
                )
            };
            match r {
                Ok(()) => {
                    let n = (used as usize).min(self.text.len());
                    let s = from_wide(&self.text[..n]);
                    return clip(s.trim_end().to_string());
                }
                Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    if used as usize > 1024 * 1024 {
                        return String::new();
                    }
                    self.text.resize(used as usize + 16, 0);
                }
                Err(_) => return String::new(),
            }
        }
        String::new()
    }
}

/// Reads provider, ID, level, time and record ID from the system values.
///
/// # Safety
/// `vals` must be the values EvtRender wrote with a system render context.
unsafe fn system_from_variants(vals: &[EVT_VARIANT]) -> SystemValues {
    let mut s = SystemValues::default();
    let get = |i: i32| vals.get(i as usize).filter(|v| v.Type & 0x80 == 0);
    if let Some(v) = get(EvtSystemProviderName.0) {
        if v.Type == EvtVarTypeString.0 as u32 && !v.Anonymous.StringVal.is_null() {
            s.provider = v.Anonymous.StringVal.to_string().unwrap_or_default();
        }
    }
    if let Some(v) = get(EvtSystemEventID.0) {
        if v.Type == EvtVarTypeUInt16.0 as u32 {
            s.id = v.Anonymous.UInt16Val as u32;
        }
    }
    if let Some(v) = get(EvtSystemLevel.0) {
        if v.Type == EvtVarTypeByte.0 as u32 {
            s.level = v.Anonymous.ByteVal;
        }
    }
    if let Some(v) = get(EvtSystemTimeCreated.0) {
        if v.Type == EvtVarTypeFileTime.0 as u32 {
            s.time = filetime_to_unix(v.Anonymous.FileTimeVal);
        }
    }
    if let Some(v) = get(EvtSystemEventRecordId.0) {
        if v.Type == EvtVarTypeUInt64.0 as u32 {
            s.record_id = v.Anonymous.UInt64Val;
        }
    }
    s
}

fn clip(mut s: String) -> String {
    if let Some((i, _)) = s.char_indices().nth(MAX_MESSAGE) {
        s.truncate(i);
        s.push('…');
    }
    s
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// FILETIME (100 ns since 1601) to UTC seconds.
pub(crate) fn filetime_to_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

// ---------------------------------------------------------------- time --

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// UTC seconds as `YYYY-MM-DDTHH:MM:SS.000Z` for XPath queries.
pub(crate) fn iso_time(t: i64) -> String {
    let t = t.max(0);
    let (y, m, d) = civil_from_days(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Parses an ISO 8601 time as Windows writes it (`2026-11-24T15:30:00.1234567Z`,
/// any number of fraction digits, `Z` or a `±HH:MM` offset) into UTC seconds.
/// Fractions are dropped.
pub fn parse_iso8601(text: &str) -> Option<i64> {
    let t = text.trim().as_bytes();
    let num = |a: usize, b: usize| -> Option<i64> {
        let s = t.get(a..b)?;
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    if t.len() < 19 || t[4] != b'-' || t[7] != b'-' || !matches!(t[10], b'T' | b't' | b' ') {
        return None;
    }
    if t[13] != b':' || t[16] != b':' {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut i = 19;
    if t.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < t.len() && t[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    let offset = match t.get(i) {
        None | Some(b'Z') | Some(b'z') => {
            if t.len() > i + 1 {
                return None;
            }
            0
        }
        Some(&sign @ (b'+' | b'-')) => {
            let oh = num(i + 1, i + 3)?;
            let om = match t.get(i + 3) {
                Some(b':') => num(i + 4, i + 6)?,
                Some(_) => num(i + 3, i + 5)?,
                None => 0,
            };
            let o = oh * 3600 + om * 60;
            if sign == b'+' {
                o
            } else {
                -o
            }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo as u32, d as u32);
    Some(days * 86_400 + h * 3600 + mi * 60 + s - offset)
}

// ----------------------------------------------------------------- XML --

/// Parses one event's XML (as EvtRender writes it) into a [`RawEvent`].
/// The message is left empty.
pub fn parse_event_xml(xml: &str) -> Option<RawEvent> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return None;
    }
    fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
        node.children()
            .find(|c| c.is_element() && c.tag_name().name() == name)
    }
    let system = child(root, "System")?;
    let mut ev = RawEvent::default();
    if let Some(p) = child(system, "Provider") {
        ev.provider = p
            .attribute("Name")
            .or_else(|| p.attribute("EventSourceName"))
            .unwrap_or_default()
            .to_string();
    }
    let text = |name: &str| child(system, name).and_then(|n| n.text()).map(str::trim);
    ev.event_id = text("EventID").and_then(|t| t.parse().ok()).unwrap_or(0);
    ev.level = text("Level").and_then(|t| t.parse().ok()).unwrap_or(0);
    ev.record_id = text("EventRecordID")
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    ev.channel = text("Channel").unwrap_or_default().to_string();
    ev.computer = text("Computer").unwrap_or_default().to_string();
    ev.time = child(system, "TimeCreated")
        .and_then(|n| n.attribute("SystemTime"))
        .and_then(parse_iso8601)
        .unwrap_or(0);
    ev.user_sid = child(system, "Security")
        .and_then(|n| n.attribute("UserID"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(data) = child(root, "EventData") {
        for d in data.children().filter(|c| c.is_element()) {
            if d.tag_name().name() != "Data" {
                continue;
            }
            let name = d.attribute("Name").unwrap_or_default().to_string();
            ev.data.push((name, node_text(d)));
        }
    } else if let Some(user) = child(root, "UserData") {
        if let Some(first) = user.children().find(|c| c.is_element()) {
            flatten(first, 0, &mut ev.data);
        }
    }
    Some(ev)
}

/// All text inside an element (usually one text node).
fn node_text(n: roxmltree::Node<'_, '_>) -> String {
    let mut s = String::new();
    for d in n.descendants().filter(|d| d.is_text()) {
        s.push_str(d.text().unwrap_or_default());
    }
    s
}

/// Leaf elements under `node` as (local name, text), recursing a little.
fn flatten(node: roxmltree::Node<'_, '_>, depth: usize, out: &mut Vec<(String, String)>) {
    for c in node.children().filter(|c| c.is_element()) {
        let has_children = c.children().any(|g| g.is_element());
        if has_children {
            if depth < 2 {
                flatten(c, depth + 1, out);
            }
        } else {
            out.push((c.tag_name().name().to_string(), node_text(c)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

    #[test]
    fn classic_unnamed_data() {
        let xml = format!(
            "<Event xmlns='{NS}'><System><Provider Name='EventLog'/>\
             <EventID Qualifiers='32768'>6008</EventID><Level>2</Level>\
             <TimeCreated SystemTime='2026-11-24T10:00:05.1234567Z'/>\
             <EventRecordID>42</EventRecordID><Channel>System</Channel>\
             <Computer>PC-ONE</Computer><Security/></System>\
             <EventData><Data>10:00:00</Data><Data></Data><Data>third</Data>\
             <Binary>00FF</Binary></EventData></Event>"
        );
        let ev = parse_event_xml(&xml).unwrap();
        assert_eq!(ev.provider, "EventLog");
        assert_eq!(ev.event_id, 6008);
        assert_eq!(ev.level, 2);
        assert_eq!(ev.time, 1_795_514_405);
        assert_eq!(ev.record_id, 42);
        assert_eq!(ev.channel, "System");
        assert_eq!(ev.computer, "PC-ONE");
        assert_eq!(ev.user_sid, None);
        assert_eq!(
            ev.data,
            vec![
                (String::new(), "10:00:00".to_string()),
                (String::new(), String::new()),
                (String::new(), "third".to_string()),
            ]
        );
        assert!(ev.message.is_empty() && ev.xml.is_empty());
    }

    #[test]
    fn named_data_and_sid() {
        let xml = format!(
            "<?xml version='1.0' encoding='utf-8'?>\
             <Event xmlns='{NS}'><System>\
             <Provider Name='Microsoft-Windows-Kernel-Power' Guid='{{331c3b3a-2005-44c2-ac5e-77220c37d6b4}}'/>\
             <EventID>41</EventID><Version>9</Version><Level>1</Level>\
             <TimeCreated SystemTime='2026-01-02T03:04:05.5Z'/>\
             <EventRecordID>9001</EventRecordID>\
             <Channel>System</Channel><Computer>pc</Computer>\
             <Security UserID='S-1-5-18'/></System>\
             <EventData><Data Name='BugcheckCode'>159</Data>\
             <Data Name='BugcheckParameter1'>0x3</Data>\
             <Data Name='SleepInProgress'>false</Data></EventData></Event>"
        );
        let ev = parse_event_xml(&xml).unwrap();
        assert_eq!(ev.provider, "Microsoft-Windows-Kernel-Power");
        assert_eq!(ev.event_id, 41);
        assert_eq!(ev.level, 1);
        assert_eq!(ev.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(ev.get("bugcheckcode"), Some("159"));
        assert_eq!(ev.num("BugcheckParameter1"), Some(3));
        assert_eq!(ev.data.len(), 3);
        assert_eq!(ev.time, parse_iso8601("2026-01-02T03:04:05Z").unwrap());
    }

    #[test]
    fn user_data_is_flattened() {
        let xml = format!(
            "<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Eventlog'/>\
             <EventID>104</EventID><Level>4</Level>\
             <TimeCreated SystemTime='2026-11-24T00:00:00Z'/></System>\
             <UserData><LogFileCleared xmlns='http://manifests.example/x'>\
             <SubjectUserName>someone</SubjectUserName>\
             <Inner><Deep>d1</Deep><Deeper><Leaf>l</Leaf></Deeper></Inner>\
             <Channel>System</Channel><Empty/></LogFileCleared>\
             <Second><Ignored>x</Ignored></Second></UserData></Event>"
        );
        let ev = parse_event_xml(&xml).unwrap();
        let names: Vec<&str> = ev.data.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["SubjectUserName", "Deep", "Leaf", "Channel", "Empty"]
        );
        assert_eq!(ev.get("Deep"), Some("d1"));
        assert_eq!(ev.get("Empty"), Some(""));
        assert_eq!(ev.channel, "");
    }

    #[test]
    fn missing_fields_and_no_namespace() {
        let ev = parse_event_xml("<Event><System><EventID>7</EventID></System></Event>").unwrap();
        assert_eq!(ev.event_id, 7);
        assert_eq!(ev.provider, "");
        assert_eq!(ev.time, 0);
        assert_eq!(ev.level, 0);
        assert!(ev.data.is_empty());
        assert!(parse_event_xml("<Event/>").is_none());
        assert!(parse_event_xml("<Other><System/></Other>").is_none());
        assert!(parse_event_xml("not xml").is_none());
        // Bad numbers become 0 rather than failing the event.
        let ev = parse_event_xml(
            "<Event><System><EventID>x</EventID><Level>9999</Level>\
             <TimeCreated SystemTime='garbage'/></System></Event>",
        )
        .unwrap();
        assert_eq!((ev.event_id, ev.level, ev.time), (0, 0, 0));
    }

    #[test]
    fn iso_times() {
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601("1970-01-01T00:00:00.0000000Z"), Some(0));
        assert_eq!(
            parse_iso8601("2026-11-24T15:30:00.9999999Z"),
            Some(1_795_534_200)
        );
        assert_eq!(parse_iso8601("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        assert_eq!(parse_iso8601("2000-03-01T00:00:00.1Z"), Some(951_868_800));
        assert_eq!(
            parse_iso8601("2026-11-24T16:30:00+01:00"),
            Some(1_795_534_200)
        );
        assert_eq!(
            parse_iso8601("2026-11-24T14:00:00-01:30"),
            Some(1_795_534_200)
        );
        assert_eq!(parse_iso8601("2026-11-24T15:30:00"), Some(1_795_534_200));
        assert_eq!(parse_iso8601("2026-11-24 15:30"), None);
        assert_eq!(parse_iso8601("2026-13-24T15:30:00Z"), None);
        assert_eq!(parse_iso8601("2026-11-24T15:30:00.Z"), None);
        assert_eq!(parse_iso8601("2026-11-24T15:30:00Zjunk"), None);
        assert_eq!(parse_iso8601(""), None);
        assert_eq!(iso_time(1_795_534_200), "2026-11-24T15:30:00.000Z");
        assert_eq!(iso_time(0), "1970-01-01T00:00:00.000Z");
        for t in [0, 951_868_800, 1_709_208_000, 4_102_444_799] {
            assert_eq!(parse_iso8601(&iso_time(t)), Some(t));
        }
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);
    }

    /// Reads a few events from the real System log; checks shapes only.
    #[test]
    #[ignore = "reads this PC's System log"]
    fn real_system_log_shapes() {
        let since = crate::timeutil::now() - 30 * 86_400;
        let events = query_since("System", since, 50).expect("System log readable");
        assert!(!events.is_empty());
        let now = crate::timeutil::now();
        for ev in &events {
            assert!(ev.time > since && ev.time <= now + 60);
            assert!(!ev.provider.is_empty());
            assert_eq!(ev.channel, "System");
            assert!(!ev.xml.is_empty());
        }
        assert!(events.windows(2).all(|w| w[0].time <= w[1].time));
    }
}
