//! What a crash dump holds: the stop code, its parameters and the crash time
//! from the header; then, without a debugger or symbols, the list of loaded
//! drivers and the crashing thread's stack, from which the verdict is made.
//!
//! Header layouts (public `DUMP_HEADER32/64` definitions, cross-checked with
//! kdmp-parser and Volatility):
//!
//! 64-bit header (`PAGE` `DU64`, 0x2000 bytes): MajorVersion 0x08,
//! MinorVersion (build) 0x0C, DirectoryTableBase 0x10, PsLoadedModuleList
//! 0x20, NumberProcessors 0x34, BugCheckCode 0x38, parameters
//! 0x40/0x48/0x50/0x58, ContextRecord 0x348 (Rsp at +0x98), DumpType 0xF98,
//! SystemTime (FILETIME) 0xFA8, SystemUpTime (100 ns) 0x1030.
//!
//! 32-bit header (`PAGE` `DUMP`, 0x1000 bytes): BugCheckCode 0x28, parameters
//! 0x2C..0x38 (32-bit), DumpType 0xF88, SystemTime 0xFC0.
//!
//! Small (triage) dumps carry a `TRIAGE_DUMP64` block right after the 64-bit
//! header. Its offsets are file offsets: CallStackOffset +0x28,
//! SizeOfCallStack +0x2C, DriverListOffset +0x30, DriverCount +0x34,
//! StringPoolOffset +0x38, StringPoolSize +0x3C. Driver entries are
//! `DUMP_DRIVER_ENTRY64` (0x90 bytes): the name's offset (a `DUMP_STRING`:
//! u32 length in characters, then UTF-16) and a `KLDR_DATA_TABLE_ENTRY64` at
//! +8 (DllBase +0x30, SizeOfImage +0x40, BaseDllName.Length +0x58,
//! TimeDateStamp +0x80).

use super::kernel::Kernel;
use super::mem::{u16_at, u32_at, u64_at, Bytes, Source};
use crate::model::{CrashDump, DumpModule};

pub const HEADER64_SIZE: usize = 0x2000;
const DRIVER_ENTRY64_SIZE: usize = 0x90;
/// Small dumps up to this size are read whole.
const SMALL_WHOLE: u64 = 64 * 1024 * 1024;
/// Stack bytes looked at from a kernel or complete dump.
const STACK_BYTES: usize = 0x6000;
/// At most this many stack hits are kept.
const STACK_HITS: usize = 64;

/// Reads everything EventForge uses from a dump. None when it is not a
/// Windows kernel crash dump at all.
pub fn read(src: &mut dyn Source) -> Option<CrashDump> {
    let n = src.size().min(HEADER64_SIZE as u64) as usize;
    let mut header = vec![0u8; n];
    if !src.read_at(0, &mut header) {
        return None;
    }
    let mut d = parse_header(&header)?;
    if &header[4..8] != b"DU64" {
        d.depth = "Only the summary at the start of the dump was read (older 32-bit dumps are not looked into further).".into();
        return Some(d);
    }
    let dump_type = u32_at(&header, 0xF98).unwrap_or(0);
    d.uptime_secs = u64_at(&header, 0x1030)
        .map(|t| t / 10_000_000)
        .filter(|s| (60..10 * 365 * 86_400).contains(s));
    d.processors = u32_at(&header, 0x34).filter(|p| (1..=4096).contains(p));

    let (modules, stack) = if dump_type == 4 {
        if src.size() > SMALL_WHOLE || header.len() < HEADER64_SIZE {
            (None, Vec::new())
        } else {
            let mut all = vec![0u8; src.size() as usize];
            if src.read_at(0, &mut all) {
                (triage_modules(&all), triage_stack(&all))
            } else {
                (None, Vec::new())
            }
        }
    } else if header.len() >= HEADER64_SIZE {
        let list_head = u64_at(&header, 0x20).unwrap_or(0);
        let rsp = u64_at(&header, 0x348 + 0x98).unwrap_or(0);
        match Kernel::open(&header, src) {
            Some(mut k) => {
                let modules = k.modules(list_head);
                let stack = if modules.is_some() {
                    k.stack(rsp, STACK_BYTES)
                } else {
                    Vec::new()
                };
                (modules, stack)
            }
            None => (None, Vec::new()),
        }
    } else {
        (None, Vec::new())
    };

    let Some(modules) = modules else {
        d.depth = if dump_type == 4 {
            "The stop code was read, but the dump's driver list could not be read safely.".into()
        } else {
            "The stop code was read, but the driver list inside this dump could not be read (the dump may be incomplete or of an unusual kind).".into()
        };
        return Some(d);
    };
    if let Some(n) = crate::kb::bugcheck(d.bugcheck).and_then(|b| b.address_param) {
        if (1..=4).contains(&n) {
            d.fault_module = module_at(&modules, d.params[n as usize - 1]).map(|m| m.name.clone());
        }
    }
    d.stack_modules = stack_hits(&modules, &stack);
    d.depth = format!(
        "Read {} loaded drivers and {} values from the crashing task's stack.",
        modules.len(),
        stack.len()
    );
    d.modules = modules;
    Some(d)
}

/// Reads a dump held in memory (tests, the self-test).
pub fn read_bytes(bytes: &[u8]) -> Option<CrashDump> {
    read(&mut Bytes(bytes))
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
    let t = crate::sources::evt::filetime_to_unix(ft);
    (946_684_800..7_258_118_400).contains(&t).then_some(t)
}

/// Parses the header at the start of a kernel dump file.
pub fn parse_header(bytes: &[u8]) -> Option<CrashDump> {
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
    Some(d)
}

/// The module whose image holds `address`. None when no module does, or when
/// two overlap there (the list cannot be trusted).
pub fn module_at(modules: &[DumpModule], address: u64) -> Option<&DumpModule> {
    let mut hits = modules
        .iter()
        .filter(|m| address >= m.base && address - m.base < m.size as u64);
    let first = hits.next()?;
    hits.next().is_none().then_some(first)
}

/// Names of the modules that stack values point into, nearest the crash
/// first. A value equal to an image's start is not a code address and is
/// skipped.
pub fn stack_hits(modules: &[DumpModule], stack: &[u64]) -> Vec<String> {
    let mut out = Vec::new();
    for &q in stack {
        if q < 0xFFFF_8000_0000_0000 {
            continue;
        }
        if let Some(m) = module_at(modules, q) {
            if q != m.base {
                out.push(m.name.clone());
                if out.len() >= STACK_HITS {
                    break;
                }
            }
        }
    }
    out
}

/// Keeps a module list only when it looks right: names of image files,
/// kernel addresses and sane sizes for (nearly) every entry.
pub fn validate_modules(mut list: Vec<DumpModule>) -> Option<Vec<DumpModule>> {
    let count = list.len();
    if count == 0 {
        return None;
    }
    let image_name = |n: &str| {
        let l = n.to_ascii_lowercase();
        (l.ends_with(".sys") || l.ends_with(".dll") || l.ends_with(".exe"))
            && !l.contains(['\\', '/', ':'])
    };
    let good_base =
        |m: &DumpModule| m.base >= 0xFFFF_8000_0000_0000 && m.size > 0 && m.size < 0x4000_0000;
    let good_names = list.iter().filter(|m| image_name(&m.name)).count();
    let good_bases = list.iter().filter(|m| good_base(m)).count();
    if good_names * 10 < count * 9 || good_bases * 10 < count * 9 {
        return None;
    }
    list.retain(|m| image_name(&m.name) && good_base(m));
    Some(list)
}

/// The loaded-driver list of a 64-bit triage dump, validated hard. `None`
/// when anything about it does not look right.
pub fn triage_modules(bytes: &[u8]) -> Option<Vec<DumpModule>> {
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

    let mut modules = Vec::with_capacity(count);
    let mut length_matches = 0usize;
    for i in 0..count {
        let e = list + i * DRIVER_ENTRY64_SIZE;
        let name_off = u32_at(bytes, e)? as usize;
        let name = dump_string(bytes, name_off, pool, pool_end)?;
        let ldr = e + 8;
        let base = u64_at(bytes, ldr + 0x30)?;
        let size = u32_at(bytes, ldr + 0x40)?;
        let base_name_len = u16_at(bytes, ldr + 0x58)? as usize;
        let timestamp = u32_at(bytes, ldr + 0x80)?;
        if base_name_len == name.encode_utf16().count() * 2 {
            length_matches += 1;
        }
        modules.push(DumpModule {
            name,
            base,
            size,
            timestamp,
        });
    }
    // The entries must agree with themselves (BaseDllName length vs. pooled
    // name), which confirms the entry stride.
    if length_matches * 10 < count * 8 {
        return None;
    }
    validate_modules(modules)
}

/// The raw stack copy a triage dump keeps of the crashing thread.
pub fn triage_stack(bytes: &[u8]) -> Vec<u64> {
    let t = HEADER64_SIZE;
    let (Some(off), Some(size)) = (u32_at(bytes, t + 0x28), u32_at(bytes, t + 0x2C)) else {
        return Vec::new();
    };
    let (off, size) = (off as usize, size as usize);
    if off < t + 0x40 || size == 0 || size > 0x40000 || off.saturating_add(size) > bytes.len() {
        return Vec::new();
    }
    bytes[off..off + size]
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8])))
        .collect()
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
pub mod tests {
    use super::*;
    use crate::crash::synth::{header64, triage, DRIVERS, FT_2026_11_24_1530};

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn header_64() {
        let d = read_bytes(&header64(0x9F, [3, 0xAA, 0xBB, 0xCC], 2)).unwrap();
        assert_eq!(d.bugcheck, 0x9F);
        assert_eq!(d.params, [3, 0xAA, 0xBB, 0xCC]);
        assert_eq!(d.dump_type, "Kernel memory dump");
        assert_eq!(d.build, Some(26100));
        assert_eq!(d.crash_time, Some(1_795_534_200));
        assert_eq!(d.processors, Some(8));
        assert!(d.modules.is_empty());
        assert!(d.depth.contains("could not be read"));
        // Only a header: still fine.
        let mut big = header64(0x1A, [0; 4], 5);
        big.truncate(0x1000);
        let d = read_bytes(&big).unwrap();
        assert_eq!(d.dump_type, "Bitmap (automatic/active) memory dump");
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
        let d = read_bytes(&b).unwrap();
        assert_eq!(d.bugcheck, 0xD1);
        assert_eq!(d.params, [0x10, 2, 0, 0x8000_1234]);
        assert_eq!(d.dump_type, "Small memory dump");
        assert_eq!(d.crash_time, Some(1_795_534_200));
        assert!(d.depth.contains("32-bit"));
    }

    #[test]
    fn truncated_and_wrong_signature() {
        let full = header64(0x9F, [0; 4], 4);
        assert!(read_bytes(&full[..0x800]).is_none());
        assert!(read_bytes(&full[..6]).is_none());
        assert!(read_bytes(&[]).is_none());
        let mut bad = full.clone();
        bad[0..4].copy_from_slice(b"MDMP");
        assert!(read_bytes(&bad).is_none());
        let mut bad = full;
        bad[4..8].copy_from_slice(b"XXXX");
        assert!(read_bytes(&bad).is_none());
        let mut b = header64(0x9F, [0; 4], 4);
        put64(&mut b, 0xFA8, 0);
        assert_eq!(read_bytes(&b).unwrap().crash_time, None);
    }

    #[test]
    fn triage_driver_list_and_stack() {
        let stack = [
            7,
            0xFFFF_F800_0000_5000,
            0xFFFF_F800_2000_0123,
            0xFFFF_F800_2000_0000, // an image start: not a code address
            0xFFFF_F800_1000_0010,
        ];
        let b = triage(0x133, [0; 4], DRIVERS, &stack);
        let list = triage_modules(&b).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[2].name, "fakenet.sys");
        assert_eq!(list[3].base, 0xFFFF_F800_2000_0000);
        assert_eq!(list[3].timestamp, 0x6700_0003);
        assert_eq!(triage_stack(&b), stack);
        assert_eq!(
            module_at(&list, 0xFFFF_F800_1000_1234).map(|m| m.name.as_str()),
            Some("fakenet.sys")
        );
        assert!(module_at(&list, 0xFFFF_F800_1002_0000).is_none());
        let d = read_bytes(&b).unwrap();
        assert_eq!(d.modules.len(), 4);
        assert_eq!(
            d.stack_modules,
            ["ntoskrnl.exe", "fakegpu.sys", "fakenet.sys"]
        );
        assert!(d.depth.starts_with("Read 4 loaded drivers"));
    }

    #[test]
    fn triage_validation_rejects_bad_lists() {
        let good = triage(0x9F, [0; 4], DRIVERS, &[]);
        let t = HEADER64_SIZE;
        let mut b = good.clone();
        put32(&mut b, t + 0x34, 100_000);
        assert!(triage_modules(&b).is_none());
        let mut b = good.clone();
        put32(&mut b, t + 0x30, (good.len() - 0x20) as u32);
        assert!(triage_modules(&b).is_none());
        // Wrong stride (entries shifted by 8 bytes).
        let mut b = good.clone();
        let list = u32_at(&good, t + 0x30).unwrap();
        put32(&mut b, t + 0x30, list + 8);
        assert!(triage_modules(&b).is_none());
        let user: Vec<(&str, u64, u32)> = DRIVERS
            .iter()
            .map(|(n, _, s)| (*n, 0x7FF6_0000_0000u64, *s))
            .collect();
        assert!(triage_modules(&triage(0x9F, [0; 4], &user, &[])).is_none());
        let odd: Vec<(&str, u64, u32)> = DRIVERS
            .iter()
            .map(|(_, b, s)| ("notes.txt", *b, *s))
            .collect();
        assert!(triage_modules(&triage(0x9F, [0; 4], &odd, &[])).is_none());
        assert!(triage_modules(&good[..HEADER64_SIZE + 0x20]).is_none());
        // A stack copy pointing past the end is ignored.
        let mut b = good.clone();
        put32(&mut b, t + 0x2C, 0x1000);
        assert!(triage_stack(&b).is_empty());
        // Overlapping images: no module is named for an address in both.
        let overlap = [
            ("a.sys", 0xFFFF_F800_1000_0000u64, 0x2000u32),
            ("b.sys", 0xFFFF_F800_1000_1000, 0x2000),
        ];
        let list = triage_modules(&triage(0x9F, [0; 4], &overlap, &[])).unwrap();
        assert!(module_at(&list, 0xFFFF_F800_1000_1800).is_none());
    }

    #[test]
    fn fault_module_from_the_address_parameter() {
        // 0xD1: parameter 4 is the code address.
        let d = read_bytes(&triage(
            0xD1,
            [0, 2, 0, 0xFFFF_F800_2000_0400],
            DRIVERS,
            &[],
        ))
        .unwrap();
        assert_eq!(d.fault_module.as_deref(), Some("fakegpu.sys"));
        // A code that is not in the knowledge base never names one.
        let d = read_bytes(&triage(
            0x0BAD_C0DE,
            [0xFFFF_F800_2000_0400; 4],
            DRIVERS,
            &[],
        ))
        .unwrap();
        assert_eq!(d.fault_module, None);
    }

    #[test]
    fn kernel_dumps_are_read_deeply() {
        use crate::crash::synth::{bitmap_dump, image, run_dump};
        let mods = [
            (
                "ntoskrnl.exe",
                0xFFFF_F801_0000_0000u64,
                0x0100_0000u32,
                1u32,
            ),
            (
                "fakeaudio.sys",
                0xFFFF_F801_3000_0000,
                0x10_0000,
                0x6600_0000,
            ),
        ];
        let stack = [0xFFFF_F801_0000_0100u64, 0xFFFF_F801_3000_0800, 1];
        let img = image(&mods, &stack);
        for (dump, kind) in [
            (
                run_dump(&img, 0x7E, [0xC000_0005, 0xFFFF_F801_3000_0800, 0, 0]),
                "Kernel memory dump",
            ),
            (
                bitmap_dump(&img, 0x7E, [0xC000_0005, 0xFFFF_F801_3000_0800, 0, 0]),
                "Bitmap (automatic/active) memory dump",
            ),
        ] {
            let d = read_bytes(&dump).unwrap();
            assert_eq!(d.dump_type, kind);
            assert_eq!(d.modules.len(), 2);
            assert_eq!(d.fault_module.as_deref(), Some("fakeaudio.sys"));
            assert_eq!(d.stack_modules, ["ntoskrnl.exe", "fakeaudio.sys"]);
            assert_eq!(d.uptime_secs, Some(3 * 3600));
        }
    }
}
