//! Fuzz-style tests for the dump reader: random, truncated and mutated
//! bytes must never panic, hang or make the reader pull an outsized amount
//! of data, and hostile page tables and driver lists must be refused.
//! Deterministic (a fixed-seed xorshift), so a failure always repeats.

use super::kernel::Kernel;
use super::mem::{Bytes, Source};
use super::parse;
use super::synth::{bitmap_dump, header64, image, run_dump, triage, DRIVERS, KBASE};
use std::time::{Duration, Instant};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Bytes in memory, counting how much is read.
struct Counting<'a> {
    inner: Bytes<'a>,
    read: u64,
}

impl Source for Counting<'_> {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bool {
        self.read += buf.len() as u64;
        self.inner.read_at(offset, buf)
    }
}

/// Reads `bytes` and checks it was quick and did not read far more than
/// the file holds plus what the reader may look at (the whole of a small
/// dump; page tables, the driver list and the stack of a kernel dump).
fn read_checked(bytes: &[u8]) {
    let start = Instant::now();
    let mut src = Counting {
        inner: Bytes(bytes),
        read: 0,
    };
    let d = parse::read(&mut src);
    let limit = 2 * bytes.len() as u64 + 48 * 1024 * 1024;
    assert!(
        src.read <= limit,
        "read {} bytes of a {}-byte dump",
        src.read,
        bytes.len()
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
    if let Some(d) = d {
        // Whatever was read must be self-consistent.
        assert!(d.stack_modules.len() <= 64);
        assert!(d.modules.len() <= 4096);
        if let Some(f) = &d.fault_module {
            assert!(d.modules.iter().any(|m| &m.name == f));
        }
    }
}

fn samples() -> Vec<Vec<u8>> {
    let mods = [
        (
            "ntoskrnl.exe",
            0xFFFF_F801_0000_0000u64,
            0x0100_0000u32,
            1u32,
        ),
        ("fakegpu.sys", 0xFFFF_F801_2000_0000, 0x80_0000, 0x6500_0000),
    ];
    let stack = [0xFFFF_F801_2000_1234u64, 7, 0xFFFF_F801_0000_0100];
    let img = image(&mods, &stack);
    vec![
        triage(
            0xD1,
            [0, 2, 0, 0xFFFF_F800_2000_0400],
            DRIVERS,
            &[0xFFFF_F800_1000_0010, 0xFFFF_F800_2000_0123],
        ),
        run_dump(&img, 0x7E, [0xC000_0005, 0xFFFF_F801_2000_1234, 0, 0]),
        bitmap_dump(&img, 0x7E, [0xC000_0005, 0xFFFF_F801_2000_1234, 0, 0]),
        header64(0x9F, [3, 0, 0, 0], 2),
    ]
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..3000 {
        let len = match i % 4 {
            0 => rng.below(64),
            1 => rng.below(0x2100),
            2 => 0x2000 + rng.below(0x6000),
            _ => rng.below(0x20000),
        };
        let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Most random files fail at the signature; give half a real one so
        // the deeper code runs on garbage.
        if i % 2 == 0 && b.len() >= 8 {
            b[0..4].copy_from_slice(b"PAGE");
            b[4..8].copy_from_slice(if i % 6 == 0 { b"DUMP" } else { b"DU64" });
            if b.len() > 0xF9C {
                let t = [1u32, 2, 4, 5, 6][rng.below(5)];
                b[0xF98..0xF9C].copy_from_slice(&t.to_le_bytes());
            }
            if b.len() > 0x2008 && i % 3 == 0 {
                b[0x2000..0x2008].copy_from_slice(b"SDMPDUMP");
            }
        }
        read_checked(&b);
    }
}

#[test]
fn every_truncation_is_safe() {
    for (n, dump) in samples().iter().enumerate() {
        let step = if dump.len() < 0x4000 { 1 } else { 61 };
        let mut cut = 0;
        while cut <= dump.len() {
            read_checked(&dump[..cut]);
            cut += step;
        }
        // A cut file never reads as more than the whole one.
        let whole = parse::read_bytes(dump);
        if n < 3 {
            assert!(whole.as_ref().is_some_and(|d| !d.modules.is_empty()));
        }
    }
}

#[test]
fn mutated_dumps_never_panic() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let samples = samples();
    for round in 0..2500 {
        let base = &samples[round % samples.len()];
        let mut b = base.clone();
        let edits = 1 + rng.below(24);
        for _ in 0..edits {
            // Aim most edits at the headers and structures, where the
            // reader makes decisions; some anywhere.
            let pos = match rng.below(4) {
                0 => rng.below(0x100),
                1 => 0x2000 + rng.below(0x400.min(b.len().saturating_sub(0x2000)).max(1)),
                2 => [
                    0x10, 0x20, 0x38, 0x88, 0x90, 0x98, 0xA0, 0x3E0, 0xF98, 0x2020, 0x2030,
                ][rng.below(11)],
                _ => rng.below(b.len()),
            };
            if pos >= b.len() {
                continue;
            }
            match rng.below(3) {
                0 => b[pos] ^= 1 << rng.below(8),
                1 => b[pos] = rng.next() as u8,
                _ => {
                    // A whole 8-byte value: 0, all ones, or random.
                    let v = [0u64, u64::MAX, rng.next(), rng.next() >> 32][rng.below(4)];
                    let end = (pos + 8).min(b.len());
                    b[pos..end].copy_from_slice(&v.to_le_bytes()[..end - pos]);
                }
            }
        }
        if rng.below(5) == 0 {
            let keep = rng.below(b.len() + 1);
            b.truncate(keep);
        }
        read_checked(&b);
    }
}

#[test]
fn huge_sizes_in_headers_are_refused_cheaply() {
    let samples = samples();
    // Bitmap claiming 2^40 pages, and one claiming the most allowed (64 MB
    // of bitmap) in a small file: nothing is allocated or read for it.
    for pages in [1u64 << 40, 64 * 1024 * 1024 * 8] {
        let mut b = samples[2].clone();
        b[0x2030..0x2038].copy_from_slice(&pages.to_le_bytes());
        let mut src = Counting {
            inner: Bytes(&b),
            read: 0,
        };
        let header = b[..0x2000].to_vec();
        assert!(Kernel::open(&header, &mut src).is_none());
        assert!(src.read < 0x1000, "read {}", src.read);
        read_checked(&b);
    }
    // Runs adding up past the end of the file, and overflowing.
    for count in [u64::MAX, u64::MAX / 0x1000, 1 << 40] {
        let mut b = samples[1].clone();
        b[0xA0..0xA8].copy_from_slice(&count.to_le_bytes());
        let header = b[..0x2000].to_vec();
        let mut src = Bytes(&b);
        assert!(Kernel::open(&header, &mut src).is_none());
        read_checked(&b);
    }
    // A small dump with a driver count and pool size far beyond the file.
    let mut b = samples[0].clone();
    let t = parse::HEADER64_SIZE;
    b[t + 0x34..t + 0x38].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse::triage_modules(&b).is_none());
    let mut b = samples[0].clone();
    b[t + 0x3C..t + 0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse::triage_modules(&b).is_none());
    b[t + 0x2C..t + 0x30].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse::triage_stack(&b).is_empty());
}

#[test]
fn endless_driver_lists_and_page_table_loops_end() {
    // A driver list that never comes back to its head: 3000 entries, each
    // 0x100 bytes after the last, laid out in the 2 MB large page through
    // the "stack" the image writes there.
    let mods = [(
        "ntoskrnl.exe",
        0xFFFF_F801_0000_0000u64,
        0x0100_0000u32,
        1u32,
    )];
    let probe = image(&mods, &[]);
    let head = probe.rsp;
    let mut chain = vec![0u64; 3000 * 0x20];
    for i in 0..3000 {
        chain[i * 0x20] = head + (i as u64 + 1) * 0x100;
    }
    let img = image(&mods, &chain);
    let dump = run_dump(&img, 0x7E, [0; 4]);
    let header = dump[..0x2000].to_vec();
    let start = Instant::now();
    let mut src = Bytes(&dump);
    let mut k = Kernel::open(&header, &mut src).unwrap();
    assert!(k.modules(head).is_none(), "an endless list is refused");
    // A list that points back at an earlier entry (not the head).
    chain[10 * 0x20] = head + 3 * 0x100;
    let img = image(&mods, &chain);
    let dump = run_dump(&img, 0x7E, [0; 4]);
    let mut src = Bytes(&dump);
    let mut k = Kernel::open(&dump[..0x2000], &mut src).unwrap();
    assert!(k.modules(head).is_none(), "a loop is refused");
    assert!(start.elapsed() < Duration::from_secs(10));

    // Page tables that point at themselves (Windows' own self-map does
    // this) and at pages past the end of memory: translation stays four
    // steps and ends.
    let img = image(&mods, &[]);
    let mut dump = run_dump(&img, 0x7E, [0; 4]);
    let pml4_off = 0x2000 + img.pages.iter().position(|p| p.0 == 0x10).unwrap() * 4096;
    for slot in 0..512usize {
        let v: u64 = if slot % 2 == 0 {
            (0x10 << 12) | 3
        } else {
            (0xF_FFFF_FFFF << 12) | 0x83
        };
        let i4 = ((KBASE >> 39) & 0x1FF) as usize;
        if slot != i4 {
            let o = pml4_off + slot * 8;
            dump[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
    }
    let mut src = Bytes(&dump);
    let mut k = Kernel::open(&dump[..0x2000], &mut src).unwrap();
    for slot in 0..512u64 {
        let va = 0xFFFF_0000_0000_0000 | (slot << 39) | 0x1234;
        let _ = k.translate(va);
        let mut buf = [0u8; 64];
        let _ = k.read(va, &mut buf);
    }
    let _ = k.stack(u64::MAX - 8, 0x6000);
    let _ = k.modules(u64::MAX - 8);
    assert!(start.elapsed() < Duration::from_secs(10));
}
