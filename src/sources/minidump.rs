//! Crash dump files (`C:\Windows\Minidump\*.dmp`, `C:\Windows\MEMORY.DMP`):
//! the header gives the stop code, its parameters and the crash time.
//!
//! Layouts (from the public `DUMP_HEADER32/64` definitions in the Windows
//! SDK metadata, cross-checked with kdmp-parser and Volatility):
//!
//! 64-bit header (`PAGE` `DU64`, 0x2000 bytes): MajorVersion 0x08,
//! MinorVersion (build) 0x0C, BugCheckCode 0x38, parameters 0x40/0x48/0x50/0x58,
//! DumpType 0xF98, SystemTime (FILETIME) 0xFA8.
//!
//! 32-bit header (`PAGE` `DUMP`, 0x1000 bytes): BugCheckCode 0x28, parameters
//! 0x2C..0x38 (32-bit), DumpType 0xF88, SystemTime 0xFC0.
//!
//! Small (triage) dumps carry a `TRIAGE_DUMP64` block right after the 64-bit
//! header. Its offsets are file offsets: DriverListOffset at +0x30,
//! DriverCount +0x34, StringPoolOffset +0x38, StringPoolSize +0x3C. Driver
//! entries are `DUMP_DRIVER_ENTRY64` (0x90 bytes): the name's offset (a
//! `DUMP_STRING`: u32 length in characters, then UTF-16) and a
//! `KLDR_DATA_TABLE_ENTRY64` at +8 (DllBase +0x30, SizeOfImage +0x40,
//! BaseDllName.Length +0x58).

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::model::{CrashDump, SourceStatus};

/// Dumps up to this size are read whole (enough for the triage data).
const READ_WHOLE_BELOW: u64 = 16 * 1024 * 1024;
/// Bytes read from bigger dumps: the header only.
const HEADER_BYTES: usize = 8 * 1024;

const HEADER64_SIZE: usize = 0x2000;
const DRIVER_ENTRY64_SIZE: usize = 0x90;

const NOTE_FOUND: &str = "Found from the crash address in the dump's driver list.";
const NOTE_WINDOWS: &str =
    "The crash address is inside Windows itself, so the dump does not say which driver caused it.";
const NOTE_NO_ADDRESS: &str =
    "This stop code does not point at one driver's code, so no driver is named.";
const NOTE_UNREADABLE: &str = "The dump's driver list could not be read.";
const NOTE_NOT_IN_LIST: &str =
    "The crash address is not inside any driver in the dump's list, so no driver is named.";
const NOTE_NO_LIST: &str =
    "This kind of dump does not include a driver list EventForge can read, so no driver is named.";

/// Scans the standard dump locations for dumps written at or after `since`.
pub fn scan_default(since: i64) -> (Vec<CrashDump>, SourceStatus) {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    scan(
        &windows.join("Minidump"),
        &windows.join("MEMORY.DMP"),
        since,
    )
}

fn scan(minidump_dir: &Path, memory_dmp: &Path, since: i64) -> (Vec<CrashDump>, SourceStatus) {
    let mut status = SourceStatus {
        name: "Crash dumps".into(),
        ..Default::default()
    };
    let mut dumps = Vec::new();
    let mut denied = false;
    let mut failed = 0usize;

    match fs::read_dir(minidump_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_dmp = path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("dmp"));
                if !is_dmp {
                    continue;
                }
                match read_dump(&path, since, false) {
                    Ok(Some(d)) => dumps.push(d),
                    Ok(None) => {}
                    Err(Failure::Denied) => denied = true,
                    Err(Failure::Unreadable) => failed += 1,
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) if e.kind() == ErrorKind::PermissionDenied => denied = true,
        Err(_) => failed += 1,
    }
    match read_dump(memory_dmp, since, true) {
        Ok(Some(d)) => dumps.push(d),
        Ok(None) => {}
        Err(Failure::Denied) => denied = true,
        Err(Failure::Unreadable) => failed += 1,
    }

    dumps.sort_by_key(|d| std::cmp::Reverse(d.crash_time.unwrap_or(d.file_time)));
    status.read = dumps.len();
    if denied {
        status.problem = Some("Needs administrator".into());
        status.needs_admin = true;
    } else if failed > 0 {
        status.problem = Some(if failed == 1 {
            "1 dump file could not be read".into()
        } else {
            format!("{failed} dump files could not be read")
        });
    }
    (dumps, status)
}

enum Failure {
    Denied,
    Unreadable,
}

/// Reads one dump if it was written at or after `since`. `Ok(None)` when it
/// is missing or older.
fn read_dump(path: &Path, since: i64, header_only: bool) -> Result<Option<CrashDump>, Failure> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(Failure::Denied),
        Err(_) => return Err(Failure::Unreadable),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    let file_time = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if file_time < since {
        return Ok(None);
    }
    let size = meta.len();
    let limit = if header_only || size >= READ_WHOLE_BELOW {
        HEADER_BYTES as u64
    } else {
        size
    };
    let mut bytes = Vec::with_capacity(limit as usize);
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(Failure::Denied),
        Err(_) => return Err(Failure::Unreadable),
    };
    if let Err(e) = file.take(limit).read_to_end(&mut bytes) {
        return Err(if e.kind() == ErrorKind::PermissionDenied {
            Failure::Denied
        } else {
            Failure::Unreadable
        });
    }
    let mut dump = parse(&bytes).ok_or(Failure::Unreadable)?;
    dump.file = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    dump.size = size;
    dump.file_time = file_time;
    Ok(Some(dump))
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// A plain name for the header's DumpType.
fn dump_type_name(t: u32) -> String {
    match t {
        1 => "Complete memory dump".into(),
        2 => "Kernel memory dump".into(),
        3 => "Header-only dump".into(),
        4 => "Small memory dump".into(),
        5 => "Bitmap (automatic/active) memory dump".into(),
        6 => "Live kernel memory dump".into(),
        8 => "Kernel memory dump (debugger)".into(),
        9 => "Kernel and user memory dump (debugger)".into(),
        10 => "Complete memory dump (debugger)".into(),
        n => format!("Memory dump (type {n})"),
    }
}

/// FILETIME to UTC seconds, when it looks like a real time (2000..2200).
fn filetime(ft: u64) -> Option<i64> {
    let t = super::evt::filetime_to_unix(ft);
    (946_684_800..7_258_118_400).contains(&t).then_some(t)
}

/// Parses the start of a kernel dump file.
pub fn parse(bytes: &[u8]) -> Option<CrashDump> {
    if bytes.get(0..4)? != b"PAGE" {
        return None;
    }
    let mut d = CrashDump::default();
    let dump_type;
    match bytes.get(4..8)? {
        b"DU64" => {
            if bytes.len() < 0xFB0 {
                return None;
            }
            d.build = u32_at(bytes, 0x0C).filter(|b| (1..1_000_000).contains(b));
            d.bugcheck = u32_at(bytes, 0x38)?;
            for (i, p) in d.params.iter_mut().enumerate() {
                *p = u64_at(bytes, 0x40 + i * 8)?;
            }
            dump_type = u32_at(bytes, 0xF98)?;
            d.crash_time = filetime(u64_at(bytes, 0xFA8)?);
        }
        b"DUMP" => {
            if bytes.len() < 0xFC8 {
                return None;
            }
            d.build = u32_at(bytes, 0x0C).filter(|b| (1..1_000_000).contains(b));
            d.bugcheck = u32_at(bytes, 0x28)?;
            for (i, p) in d.params.iter_mut().enumerate() {
                *p = u32_at(bytes, 0x2C + i * 4)? as u64;
            }
            dump_type = u32_at(bytes, 0xF88)?;
            d.crash_time = filetime(u64_at(bytes, 0xFC0)?);
        }
        _ => return None,
    }
    d.dump_type = dump_type_name(dump_type);

    let address_param = crate::kb::bugcheck(d.bugcheck).and_then(|b| b.address_param);
    let address = match address_param {
        Some(n @ 1..=4) => d.params[n as usize - 1],
        _ => {
            d.driver_note = NOTE_NO_ADDRESS.into();
            return Some(d);
        }
    };
    let is64 = &bytes[4..8] == b"DU64";
    if !is64 || dump_type != 4 {
        d.driver_note = NOTE_NO_LIST.into();
        return Some(d);
    }
    let (driver, note) = driver_for_address(bytes, address);
    d.driver = driver;
    d.driver_note = note.into();
    Some(d)
}

/// Names the driver whose image contains `address`, using the triage
/// driver list of a 64-bit small dump.
fn driver_for_address(bytes: &[u8], address: u64) -> (Option<String>, &'static str) {
    let Some(drivers) = triage_drivers(bytes) else {
        return (None, NOTE_UNREADABLE);
    };
    let hits: Vec<&Driver> = drivers
        .iter()
        .filter(|d| address >= d.base && address - d.base < d.size as u64)
        .collect();
    match hits.as_slice() {
        [] => (None, NOTE_NOT_IN_LIST),
        [one] => {
            let lower = one.name.to_ascii_lowercase();
            const WINDOWS: [&str; 5] = [
                "ntoskrnl.exe",
                "ntkrnlmp.exe",
                "ntkrnlpa.exe",
                "ntkrpamp.exe",
                "hal.dll",
            ];
            if WINDOWS.contains(&lower.as_str()) {
                (None, NOTE_WINDOWS)
            } else {
                (Some(one.name.clone()), NOTE_FOUND)
            }
        }
        // Overlapping images: the list cannot be trusted.
        _ => (None, NOTE_UNREADABLE),
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Driver {
    name: String,
    base: u64,
    size: u32,
}

/// The loaded-driver list of a 64-bit triage dump, validated hard. `None`
/// when anything about it does not look right.
fn triage_drivers(bytes: &[u8]) -> Option<Vec<Driver>> {
    let t = HEADER64_SIZE;
    let list = u32_at(bytes, t + 0x30)? as usize;
    let count = u32_at(bytes, t + 0x34)? as usize;
    let pool = u32_at(bytes, t + 0x38)? as usize;
    let pool_size = u32_at(bytes, t + 0x3C)? as usize;
    if !(1..=4096).contains(&count) || list < t + 0x40 || pool < t + 0x40 {
        return None;
    }
    let list_end = list.checked_add(count.checked_mul(DRIVER_ENTRY64_SIZE)?)?;
    let pool_end = pool.checked_add(pool_size)?;
    if list_end > bytes.len() || pool_end > bytes.len() || pool_size < 6 {
        return None;
    }
    // The list and the string pool must not overlap.
    if list < pool_end && pool < list_end {
        return None;
    }

    let mut drivers = Vec::with_capacity(count);
    let mut length_matches = 0usize;
    for i in 0..count {
        let e = list + i * DRIVER_ENTRY64_SIZE;
        let name_off = u32_at(bytes, e)? as usize;
        let name = dump_string(bytes, name_off, pool, pool_end)?;
        let ldr = e + 8;
        let base = u64_at(bytes, ldr + 0x30)?;
        let size = u32_at(bytes, ldr + 0x40)?;
        let base_name_len = u16_at(bytes, ldr + 0x58)? as usize;
        if base_name_len == name.encode_utf16().count() * 2 {
            length_matches += 1;
        }
        drivers.push(Driver { name, base, size });
    }

    // Every name must look like an image file, every base like a kernel
    // address with a sane size; and the entries must agree with themselves
    // (BaseDllName length vs. pooled name), which confirms the entry stride.
    let image_name = |n: &str| {
        let l = n.to_ascii_lowercase();
        l.ends_with(".sys") || l.ends_with(".dll") || l.ends_with(".exe")
    };
    let good_names = drivers.iter().filter(|d| image_name(&d.name)).count();
    let good_bases = drivers
        .iter()
        .filter(|d| d.base >= 0xFFFF_8000_0000_0000 && d.size > 0 && d.size < 0x4000_0000)
        .count();
    if good_names * 10 < count * 9 || good_bases * 10 < count * 9 || length_matches * 10 < count * 8
    {
        return None;
    }
    drivers.retain(|d| {
        image_name(&d.name) && d.base >= 0xFFFF_8000_0000_0000 && d.size > 0 && d.size < 0x4000_0000
    });
    Some(drivers)
}

/// A `DUMP_STRING` (u32 length in characters, UTF-16 text) inside the pool.
fn dump_string(bytes: &[u8], off: usize, pool: usize, pool_end: usize) -> Option<String> {
    if off < pool || off + 4 > pool_end {
        return None;
    }
    let len = u32_at(bytes, off)? as usize;
    if !(1..=260).contains(&len) {
        return None;
    }
    let end = off + 4 + len * 2;
    if end > pool_end {
        return None;
    }
    let units: Vec<u16> = (off + 4..end)
        .step_by(2)
        .map(|i| u16::from_le_bytes([bytes[i], bytes[i + 1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    let ok = s.chars().all(|c| {
        !c.is_control() && !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    });
    ok.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FT_2026_11_24_1530: u64 = (1_795_534_200 + 11_644_473_600) * 10_000_000;

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn header64(code: u32, params: [u64; 4], dump_type: u32) -> Vec<u8> {
        let mut b = vec![0u8; HEADER64_SIZE];
        b[0..4].copy_from_slice(b"PAGE");
        b[4..8].copy_from_slice(b"DU64");
        put32(&mut b, 0x08, 0xF);
        put32(&mut b, 0x0C, 26100);
        put32(&mut b, 0x38, code);
        for (i, p) in params.iter().enumerate() {
            put64(&mut b, 0x40 + i * 8, *p);
        }
        put32(&mut b, 0xF98, dump_type);
        put64(&mut b, 0xFA8, FT_2026_11_24_1530);
        b
    }

    /// A small dump with a triage block listing `drivers`.
    fn triage(code: u32, params: [u64; 4], drivers: &[(&str, u64, u32)]) -> Vec<u8> {
        let mut b = header64(code, params, 4);
        b.resize(HEADER64_SIZE + 0x100, 0);
        let list = b.len();
        b.resize(list + drivers.len() * DRIVER_ENTRY64_SIZE, 0);
        let pool = b.len();
        let mut names = Vec::new();
        for (name, _, _) in drivers {
            names.push(b.len());
            let units: Vec<u16> = name.encode_utf16().collect();
            b.extend_from_slice(&(units.len() as u32).to_le_bytes());
            for u in &units {
                b.extend_from_slice(&u.to_le_bytes());
            }
            b.extend_from_slice(&[0, 0]);
        }
        let pool_size = b.len() - pool;
        for (i, (name, base, size)) in drivers.iter().enumerate() {
            let e = list + i * DRIVER_ENTRY64_SIZE;
            put32(&mut b, e, names[i] as u32);
            put64(&mut b, e + 8 + 0x30, *base);
            put32(&mut b, e + 8 + 0x40, *size);
            let len = (name.encode_utf16().count() * 2) as u16;
            b[e + 8 + 0x58..e + 8 + 0x5A].copy_from_slice(&len.to_le_bytes());
        }
        let t = HEADER64_SIZE;
        put32(&mut b, t + 0x30, list as u32);
        put32(&mut b, t + 0x34, drivers.len() as u32);
        put32(&mut b, t + 0x38, pool as u32);
        put32(&mut b, t + 0x3C, pool_size as u32);
        b
    }

    const DRIVERS: &[(&str, u64, u32)] = &[
        ("ntoskrnl.exe", 0xFFFF_F800_0000_0000, 0x0100_0000),
        ("hal.dll", 0xFFFF_F800_0200_0000, 0x0010_0000),
        ("fakenet.sys", 0xFFFF_F800_1000_0000, 0x0002_0000),
        ("fakegpu.sys", 0xFFFF_F800_2000_0000, 0x0080_0000),
    ];

    #[test]
    fn header_64() {
        let d = parse(&header64(0x9F, [3, 0xAA, 0xBB, 0xCC], 2)).unwrap();
        assert_eq!(d.bugcheck, 0x9F);
        assert_eq!(d.params, [3, 0xAA, 0xBB, 0xCC]);
        assert_eq!(d.dump_type, "Kernel memory dump");
        assert_eq!(d.build, Some(26100));
        assert_eq!(d.crash_time, Some(1_795_534_200));
        assert!(d.driver.is_none());
        assert!(!d.driver_note.is_empty());
        // Only the first 8 KB of a big dump are read: still fine.
        let mut big = header64(0x1A, [0; 4], 5);
        big.truncate(HEADER_BYTES);
        let d = parse(&big).unwrap();
        assert_eq!(d.dump_type, "Bitmap (automatic/active) memory dump");
        assert!(d.driver.is_none());
    }

    #[test]
    fn header_32() {
        let mut b = vec![0u8; 0x1000];
        b[0..4].copy_from_slice(b"PAGE");
        b[4..8].copy_from_slice(b"DUMP");
        put32(&mut b, 0x0C, 2600);
        put32(&mut b, 0x28, 0xD1);
        put32(&mut b, 0x2C, 0x10);
        put32(&mut b, 0x30, 2);
        put32(&mut b, 0x34, 0);
        put32(&mut b, 0x38, 0x8000_1234);
        put32(&mut b, 0xF88, 4);
        put64(&mut b, 0xFC0, FT_2026_11_24_1530);
        let d = parse(&b).unwrap();
        assert_eq!(d.bugcheck, 0xD1);
        assert_eq!(d.params, [0x10, 2, 0, 0x8000_1234]);
        assert_eq!(d.dump_type, "Small memory dump");
        assert_eq!(d.build, Some(2600));
        assert_eq!(d.crash_time, Some(1_795_534_200));
        assert!(d.driver.is_none());
    }

    #[test]
    fn truncated_and_wrong_signature() {
        let full = header64(0x9F, [0; 4], 4);
        assert!(parse(&full[..0x800]).is_none());
        assert!(parse(&full[..6]).is_none());
        assert!(parse(&[]).is_none());
        let mut bad = full.clone();
        bad[0..4].copy_from_slice(b"MDMP");
        assert!(parse(&bad).is_none());
        let mut bad = full;
        bad[4..8].copy_from_slice(b"XXXX");
        assert!(parse(&bad).is_none());
        // A zero time is not a crash time.
        let mut b = header64(0x9F, [0; 4], 4);
        put64(&mut b, 0xFA8, 0);
        assert_eq!(parse(&b).unwrap().crash_time, None);
    }

    #[test]
    fn triage_driver_list() {
        let b = triage(0x9F, [0; 4], DRIVERS);
        let list = triage_drivers(&b).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[2].name, "fakenet.sys");
        assert_eq!(list[3].base, 0xFFFF_F800_2000_0000);

        let in_net = 0xFFFF_F800_1000_1234;
        assert_eq!(
            driver_for_address(&b, in_net),
            (Some("fakenet.sys".to_string()), NOTE_FOUND)
        );
        let in_kernel = 0xFFFF_F800_0000_5000;
        assert_eq!(driver_for_address(&b, in_kernel), (None, NOTE_WINDOWS));
        let in_hal = 0xFFFF_F800_0200_0010;
        assert_eq!(driver_for_address(&b, in_hal), (None, NOTE_WINDOWS));
        // Just past the end of an image.
        let past = 0xFFFF_F800_1002_0000;
        assert_eq!(driver_for_address(&b, past), (None, NOTE_NOT_IN_LIST));
    }

    #[test]
    fn triage_validation_rejects_bad_lists() {
        let good = triage(0x9F, [0; 4], DRIVERS);
        let t = HEADER64_SIZE;
        // Count far too large.
        let mut b = good.clone();
        put32(&mut b, t + 0x34, 100_000);
        assert!(triage_drivers(&b).is_none());
        // List beyond the end of the file.
        let mut b = good.clone();
        put32(&mut b, t + 0x30, (good.len() - 0x20) as u32);
        assert!(triage_drivers(&b).is_none());
        // Wrong stride (entries shifted by 8 bytes).
        let mut b = good.clone();
        let list = u32_at(&good, t + 0x30).unwrap();
        put32(&mut b, t + 0x30, list + 8);
        assert!(triage_drivers(&b).is_none());
        // User-mode looking bases.
        let user: Vec<(&str, u64, u32)> = DRIVERS
            .iter()
            .map(|(n, _, s)| (*n, 0x7FF6_0000_0000u64, *s))
            .collect();
        assert!(triage_drivers(&triage(0x9F, [0; 4], &user)).is_none());
        // Names that are not image files.
        let odd: Vec<(&str, u64, u32)> = DRIVERS
            .iter()
            .map(|(_, b, s)| ("notes.txt", *b, *s))
            .collect();
        assert!(triage_drivers(&triage(0x9F, [0; 4], &odd)).is_none());
        // Truncated file: the triage block is missing.
        assert!(triage_drivers(&good[..HEADER64_SIZE + 0x20]).is_none());
        assert_eq!(
            driver_for_address(&good[..HEADER64_SIZE], 0),
            (None, NOTE_UNREADABLE)
        );
    }

    #[test]
    fn parse_names_driver_only_with_an_address_param() {
        // A stop code the knowledge base says carries a code address, if any.
        if let Some(info) = crate::kb::all_bugchecks()
            .iter()
            .find(|b| matches!(b.address_param, Some(1..=4)))
        {
            let n = info.address_param.unwrap() as usize;
            let mut params = [0u64; 4];
            params[n - 1] = 0xFFFF_F800_2000_0400;
            let d = parse(&triage(info.code, params, DRIVERS)).unwrap();
            assert_eq!(d.driver.as_deref(), Some("fakegpu.sys"));
            assert_eq!(d.driver_note, NOTE_FOUND);
            // The same crash in a kernel dump: no driver list.
            let d = parse(&header64(info.code, params, 2)).unwrap();
            assert_eq!(d.driver, None);
            assert_eq!(d.driver_note, NOTE_NO_LIST);
        }
        // A code that is not in the knowledge base never names a driver.
        let d = parse(&triage(0x0BAD_C0DE, [0xFFFF_F800_2000_0400; 4], DRIVERS)).unwrap();
        assert_eq!(d.driver, None);
        assert_eq!(d.driver_note, NOTE_NO_ADDRESS);
    }

    #[test]
    fn scan_missing_folder_is_fine() {
        let dir = std::env::temp_dir().join("eventforge-no-such-dir-4f2a");
        let (dumps, status) = scan(&dir.join("Minidump"), &dir.join("MEMORY.DMP"), 0);
        assert!(dumps.is_empty());
        assert_eq!(status.read, 0);
        assert_eq!(status.problem, None);
        assert!(!status.needs_admin);
    }
}
