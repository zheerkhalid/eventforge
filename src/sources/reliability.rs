//! Reliability records and Windows' stability index through WMI
//! (`Win32_ReliabilityRecords`, `Win32_ReliabilityStabilityMetrics`).

use std::time::{Duration, Instant};

use windows::core::{BSTR, PCWSTR, VARIANT};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    SAFEARRAY,
};
use windows::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemContext, IWbemLocator, IWbemServices, WbemLocator,
    WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT,
};

use crate::model::{same_provider, RawEvent, SourceStatus};

/// Total time allowed for both queries.
const BUDGET: Duration = Duration::from_secs(45);
/// Most records read.
const MAX_RECORDS: usize = 5000;

/// Records kept even when the knowledge base does not list them, with the
/// level they are given (2 = a failure, 4 = a success).
const KEEP: &[(&str, u32, u8)] = &[
    ("Application Error", 1000, 2),
    ("Application Hang", 1002, 2),
    ("Microsoft-Windows-WER-SystemErrorReporting", 1001, 2),
    ("EventLog", 6008, 2),
    ("Microsoft-Windows-WindowsUpdateClient", 19, 4),
    ("Microsoft-Windows-WindowsUpdateClient", 20, 2),
    ("MsiInstaller", 11707, 4),
    ("MsiInstaller", 11708, 2),
    ("MsiInstaller", 1033, 4),
    ("MsiInstaller", 1034, 4),
];

/// Records since `since` as raw events (channel "Reliability"), Windows'
/// stability index samples, and how reading went.
pub fn read(since: i64) -> (Vec<RawEvent>, Vec<(i64, f64)>, SourceStatus) {
    let mut status = SourceStatus {
        name: "Reliability records".into(),
        ..Default::default()
    };
    match read_wmi(since) {
        Ok((events, stability)) => {
            status.read = events.len();
            (events, stability, status)
        }
        Err(problem) => {
            status.problem = Some(problem);
            (Vec::new(), Vec::new(), status)
        }
    }
}

/// Undoes CoInitializeEx when this thread's initialization succeeded.
struct ComGuard(bool);

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: paired with a successful CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

type WmiResult = Result<(Vec<RawEvent>, Vec<(i64, f64)>), String>;

fn read_wmi(since: i64) -> WmiResult {
    let deadline = Instant::now() + BUDGET;
    // SAFETY: COM calls on this thread; every interface is released before
    // the guard uninitializes COM (declaration order: guard first).
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let _guard = if hr == RPC_E_CHANGED_MODE {
        ComGuard(false)
    } else if hr.is_ok() {
        ComGuard(true)
    } else {
        return Err(plain(hr.into()));
    };
    let services = connect().map_err(plain)?;
    let since_cim = cim_time(since);

    let query = format!(
        "SELECT SourceName, EventIdentifier, TimeGenerated, Message, InsertionStrings, \
         ProductName, RecordNumber, LogFile FROM Win32_ReliabilityRecords \
         WHERE TimeGenerated >= '{since_cim}'"
    );
    let mut events = Vec::new();
    let records = exec(&services, &query).map_err(plain)?;
    each(&records, deadline, MAX_RECORDS, |obj| {
        if let Some(ev) = record(obj) {
            events.push(ev);
        }
    });

    let query = format!(
        "SELECT SystemStabilityIndex, TimeGenerated FROM Win32_ReliabilityStabilityMetrics \
         WHERE TimeGenerated >= '{since_cim}'"
    );
    let mut stability = Vec::new();
    // The index is a nice extra: failing to read it is not a problem.
    if let Ok(metrics) = exec(&services, &query) {
        each(&metrics, deadline, MAX_RECORDS, |obj| {
            let time = get_string(obj, "TimeGenerated").and_then(|t| parse_cim_datetime(&t));
            let index = get_string(obj, "SystemStabilityIndex").and_then(|v| v.trim().parse().ok());
            if let (Some(t), Some(i)) = (time, index) {
                let i: f64 = i;
                if (0.0..=10.0).contains(&i) {
                    stability.push((t, i));
                }
            }
        });
    }
    stability.sort_by_key(|(t, _)| *t);
    Ok((events, stability))
}

fn connect() -> windows::core::Result<IWbemServices> {
    // SAFETY: plain COM calls with valid arguments.
    unsafe {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
        let services = locator.ConnectServer(
            &BSTR::from("ROOT\\CIMV2"),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None::<&IWbemContext>,
        )?;
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
        Ok(services)
    }
}

fn exec(services: &IWbemServices, query: &str) -> windows::core::Result<IEnumWbemClassObject> {
    // SAFETY: plain COM call.
    unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(query),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None::<&IWbemContext>,
        )
    }
}

/// Calls `f` for each object until the enumeration ends, `max` objects were
/// seen or the deadline passes.
fn each(
    objects: &IEnumWbemClassObject,
    deadline: Instant,
    max: usize,
    mut f: impl FnMut(&IWbemClassObject),
) {
    let mut seen = 0usize;
    while seen < max {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let timeout = left.as_millis().min(5_000) as i32;
        let mut batch: [Option<IWbemClassObject>; 32] = Default::default();
        let mut returned = 0u32;
        // SAFETY: `batch` receives up to 32 objects; they are released on drop.
        let hr = unsafe { objects.Next(timeout, &mut batch, &mut returned) };
        for obj in batch.iter().take(returned as usize).flatten() {
            f(obj);
            seen += 1;
        }
        if hr.is_err() {
            break;
        }
        if hr.0 == WBEM_S_TIMEDOUT.0 {
            continue;
        }
        // WBEM_S_FALSE: fewer than asked, the end of the results.
        if returned < batch.len() as u32 {
            break;
        }
    }
}

/// One reliability record as a raw event, when it is worth keeping.
fn record(obj: &IWbemClassObject) -> Option<RawEvent> {
    let provider = get_string(obj, "SourceName")?.trim().to_string();
    let id: u32 = get_string(obj, "EventIdentifier")?
        .trim()
        .parse::<i64>()
        .ok()? as u32;
    let time = get_string(obj, "TimeGenerated").and_then(|t| parse_cim_datetime(&t))?;
    let keep = KEEP
        .iter()
        .find(|(p, i, _)| *i == id && same_provider(p, &provider));
    let known = crate::kb::event(&provider, id).is_some();
    if keep.is_none() && !known {
        return None;
    }
    let level = keep.map(|(_, _, l)| *l).unwrap_or(0);
    let mut data: Vec<(String, String)> = get_strings(obj, "InsertionStrings")
        .into_iter()
        .map(|v| (String::new(), v))
        .collect();
    if let Some(p) = get_string(obj, "ProductName").filter(|p| !p.trim().is_empty()) {
        data.push(("ProductName".into(), p));
    }
    Some(RawEvent {
        channel: "Reliability".into(),
        provider,
        event_id: id,
        level,
        time,
        record_id: get_string(obj, "RecordNumber")
            .and_then(|r| r.trim().parse().ok())
            .unwrap_or(0),
        data,
        message: get_string(obj, "Message").unwrap_or_default(),
        ..Default::default()
    })
}

fn get(obj: &IWbemClassObject, name: &str) -> Option<VARIANT> {
    let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut v = VARIANT::new();
    // SAFETY: `w` is NUL-terminated; `v` receives a copy that VARIANT frees.
    unsafe { obj.Get(PCWSTR(w.as_ptr()), 0, &mut v, None, None).ok()? };
    Some(v)
}

const VT_EMPTY: u16 = 0;
const VT_NULL: u16 = 1;
const VT_BSTR: u16 = 8;
const VT_ARRAY: u16 = 0x2000;

fn vt(v: &VARIANT) -> u16 {
    // SAFETY: reading the type tag of an initialized VARIANT.
    unsafe { v.as_raw().Anonymous.Anonymous.vt }
}

/// A scalar property as text (numbers are converted by Windows).
fn get_string(obj: &IWbemClassObject, name: &str) -> Option<String> {
    let v = get(obj, name)?;
    let t = vt(&v);
    if t == VT_EMPTY || t == VT_NULL || t & VT_ARRAY != 0 {
        return None;
    }
    BSTR::try_from(&v).ok().map(|b| b.to_string())
}

/// A string array property (empty when missing).
fn get_strings(obj: &IWbemClassObject, name: &str) -> Vec<String> {
    let Some(v) = get(obj, name) else {
        return Vec::new();
    };
    if vt(&v) != VT_ARRAY | VT_BSTR {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: the VARIANT holds a one-dimensional SAFEARRAY of BSTRs; each
    // element is copied into a BSTR that frees itself.
    unsafe {
        let psa = v.as_raw().Anonymous.Anonymous.Anonymous.parray as *const SAFEARRAY;
        if psa.is_null() {
            return out;
        }
        let (Ok(lo), Ok(hi)) = (SafeArrayGetLBound(psa, 1), SafeArrayGetUBound(psa, 1)) else {
            return out;
        };
        for i in lo..=hi.min(lo.saturating_add(200)) {
            let mut b = BSTR::new();
            if SafeArrayGetElement(psa, &i, (&mut b as *mut BSTR).cast()).is_ok() {
                out.push(b.to_string());
            }
        }
    }
    out
}

fn plain(e: windows::core::Error) -> String {
    let code = e.code().0 as u32;
    match code {
        // WBEM_E_INVALID_CLASS, WBEM_E_NOT_FOUND, WBEM_E_INVALID_NAMESPACE,
        // WBEM_E_NOT_SUPPORTED, service disabled.
        0x8004_1010 | 0x8004_1002 | 0x8004_100E | 0x8004_100C | 0x8007_0422 => {
            "Turned off on this PC".into()
        }
        0x8007_0005 | 0x8004_1003 => "Needs administrator".into(),
        _ => {
            let msg: String = e
                .message()
                .trim()
                .trim_end_matches('.')
                .chars()
                .take(120)
                .collect();
            if msg.is_empty() {
                format!("Could not be read (error 0x{code:08X})")
            } else {
                format!("Could not be read: {msg} (0x{code:08X})")
            }
        }
    }
}

/// UTC seconds as a CIM datetime (`yyyymmddHHMMSS.000000+000`).
fn cim_time(t: i64) -> String {
    let iso = super::evt::iso_time(t);
    // iso: YYYY-MM-DDTHH:MM:SS.000Z
    format!(
        "{}{}{}{}{}{}.000000+000",
        &iso[0..4],
        &iso[5..7],
        &iso[8..10],
        &iso[11..13],
        &iso[14..16],
        &iso[17..19]
    )
}

/// Parses a CIM datetime (`20261124153000.000000+060`, the offset in
/// minutes east of UTC) into UTC seconds.
pub fn parse_cim_datetime(text: &str) -> Option<i64> {
    let t = text.trim().as_bytes();
    if t.len() < 14 {
        return None;
    }
    let num = |a: usize, b: usize| -> Option<i64> {
        let s = t.get(a..b)?;
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse().ok()
    };
    let (y, mo, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (h, mi, s) = (num(8, 10)?, num(10, 12)?, num(12, 14)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut offset = 0i64;
    if t.len() > 14 {
        if t[14] != b'.' {
            return None;
        }
        let rest = &t[15..];
        let sign_at = rest.iter().position(|c| *c == b'+' || *c == b'-');
        let frac = &rest[..sign_at.unwrap_or(rest.len())];
        if !frac.iter().all(u8::is_ascii_digit) {
            return None;
        }
        if let Some(p) = sign_at {
            let digits = &rest[p + 1..];
            if digits.is_empty() || digits.len() > 4 || !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let minutes: i64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
            offset = if rest[p] == b'+' { minutes } else { -minutes } * 60;
        }
    }
    let days = super::evt::days_from_civil(y, mo as u32, d as u32);
    Some(days * 86_400 + h * 3600 + mi * 60 + s - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cim_datetimes() {
        // 2026-11-24 15:30:00 local at UTC+1 is 14:30 UTC.
        assert_eq!(
            parse_cim_datetime("20261124153000.000000+060"),
            Some(1_795_534_200 - 3600)
        );
        assert_eq!(
            parse_cim_datetime("20261124153000.000000+000"),
            Some(1_795_534_200)
        );
        assert_eq!(
            parse_cim_datetime("20261124153000.123456-300"),
            Some(1_795_534_200 + 5 * 3600)
        );
        assert_eq!(parse_cim_datetime("20261124153000"), Some(1_795_534_200));
        assert_eq!(parse_cim_datetime("19700101000000.000000+000"), Some(0));
        assert_eq!(parse_cim_datetime("2026112415300"), None);
        assert_eq!(parse_cim_datetime("2026112415300x.000000+000"), None);
        assert_eq!(parse_cim_datetime("20261324153000.000000+000"), None);
        assert_eq!(parse_cim_datetime("20261124153000.****** +000"), None);
        assert_eq!(parse_cim_datetime("20261124153000.000000+"), None);
        assert_eq!(parse_cim_datetime(""), None);
    }

    #[test]
    fn cim_time_round_trip() {
        assert_eq!(cim_time(1_795_534_200), "20261124153000.000000+000");
        for t in [0, 951_868_800, 1_709_208_000, 1_795_534_200] {
            assert_eq!(parse_cim_datetime(&cim_time(t)), Some(t));
        }
    }

    #[test]
    fn keep_list_matches_providers_loosely() {
        let hit = |p: &str, id: u32| {
            KEEP.iter()
                .any(|(kp, ki, _)| *ki == id && same_provider(kp, p))
        };
        assert!(hit("Application Error", 1000));
        assert!(hit("WindowsUpdateClient", 20));
        assert!(hit("Microsoft-Windows-WER-SystemErrorReporting", 1001));
        assert!(!hit("Application Error", 1001));
    }
}
