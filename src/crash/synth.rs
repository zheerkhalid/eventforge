//! Synthetic crash dumps, built byte by byte for the tests and the
//! self-test: a small dump with a driver list and a stack copy, and kernel
//! dumps with real page tables in both the run and the bitmap layout. All
//! names are invented.

use std::collections::HashMap;

const HEADER64_SIZE: usize = 0x2000;
const DRIVER_ENTRY64_SIZE: usize = 0x90;

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub const FT_2026_11_24_1530: u64 = (1_795_534_200 + 11_644_473_600) * 10_000_000;

pub fn header64(code: u32, params: [u64; 4], dump_type: u32) -> Vec<u8> {
    let mut b = vec![0u8; HEADER64_SIZE];
    b[0..4].copy_from_slice(b"PAGE");
    b[4..8].copy_from_slice(b"DU64");
    put32(&mut b, 0x08, 0xF);
    put32(&mut b, 0x0C, 26100);
    put32(&mut b, 0x34, 8);
    put32(&mut b, 0x38, code);
    for (i, p) in params.iter().enumerate() {
        put64(&mut b, 0x40 + i * 8, *p);
    }
    put32(&mut b, 0xF98, dump_type);
    put64(&mut b, 0xFA8, FT_2026_11_24_1530);
    b
}

/// A small dump with a triage block listing `drivers` and a stack copy.
pub fn triage(code: u32, params: [u64; 4], drivers: &[(&str, u64, u32)], stack: &[u64]) -> Vec<u8> {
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
        put32(&mut b, e + 8 + 0x80, 0x6700_0000 + i as u32);
    }
    let stack_off = b.len();
    for q in stack {
        b.extend_from_slice(&q.to_le_bytes());
    }
    let t = HEADER64_SIZE;
    put32(&mut b, t + 0x28, stack_off as u32);
    put32(&mut b, t + 0x2C, (stack.len() * 8) as u32);
    put32(&mut b, t + 0x30, list as u32);
    put32(&mut b, t + 0x34, drivers.len() as u32);
    put32(&mut b, t + 0x38, pool as u32);
    put32(&mut b, t + 0x3C, pool_size as u32);
    b
}

pub const DRIVERS: &[(&str, u64, u32)] = &[
    ("ntoskrnl.exe", 0xFFFF_F800_0000_0000, 0x0100_0000),
    ("hal.dll", 0xFFFF_F800_0200_0000, 0x0010_0000),
    ("fakenet.sys", 0xFFFF_F800_1000_0000, 0x0002_0000),
    ("fakegpu.sys", 0xFFFF_F800_2000_0000, 0x0080_0000),
];

pub const KBASE: u64 = 0xFFFF_F800_0000_0000;

pub struct Image {
    /// Physical page number -> contents.
    pub pages: Vec<(u64, Vec<u8>)>,
    pub cr3: u64,
    pub list_head: u64,
    pub rsp: u64,
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

/// Lays out page tables mapping KBASE + i * 4 KB to physical page
/// 0x100 + i (i < 16), plus a 2 MB large page at KBASE + 2 MB, a module
/// list and a stack. `stack` values are written from `rsp` upward.
pub fn image(modules: &[(&str, u64, u32, u32)], stack: &[u64]) -> Image {
    let pml4 = 0x10u64;
    let pdpt = 0x11u64;
    let pd = 0x12u64;
    let pt = 0x13u64;
    let mut tables: HashMap<u64, Vec<u8>> = HashMap::new();
    for p in [pml4, pdpt, pd, pt] {
        tables.insert(p, vec![0u8; 4096]);
    }
    let entry = |pfn: u64, large: bool| (pfn << 12) | 3 | (if large { 0x80 } else { 0 });
    let i4 = ((KBASE >> 39) & 0x1FF) as usize;
    put(
        tables.get_mut(&pml4).unwrap(),
        i4 * 8,
        &entry(pdpt, false).to_le_bytes(),
    );
    put(
        tables.get_mut(&pdpt).unwrap(),
        0,
        &entry(pd, false).to_le_bytes(),
    );
    put(
        tables.get_mut(&pd).unwrap(),
        0,
        &entry(pt, false).to_le_bytes(),
    );
    // 2 MB large page at KBASE + 2 MB -> physical 0x400000 (page 0x400).
    put(
        tables.get_mut(&pd).unwrap(),
        8,
        &((0x400u64 << 12) | 0x83).to_le_bytes(),
    );
    for i in 0..16u64 {
        put(
            tables.get_mut(&pt).unwrap(),
            i as usize * 8,
            &entry(0x100 + i, false).to_le_bytes(),
        );
    }
    let mut mem: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut write = |va: u64, data: &[u8]| {
        for (k, byte) in data.iter().enumerate() {
            let a = va + k as u64;
            let off = a - KBASE;
            let pfn = if off < 0x20_0000 {
                0x100 + off / 4096
            } else {
                0x400 + (off - 0x20_0000) / 4096
            };
            let page = mem.entry(pfn).or_insert_with(|| vec![0u8; 4096]);
            page[(a % 4096) as usize] = *byte;
        }
    };
    // Module list in page 0..2, names in page 3, stack in the large page.
    let head = KBASE + 0x10;
    let entry_va = |i: usize| KBASE + 0x100 + i as u64 * 0x100;
    let names_va = |i: usize| KBASE + 0x3000 + i as u64 * 0x80;
    let n = modules.len();
    let flink = |i: usize| if i + 1 < n { entry_va(i + 1) } else { head };
    write(
        head,
        &(if n > 0 { entry_va(0) } else { head }).to_le_bytes(),
    );
    write(
        head + 8,
        &(if n > 0 { entry_va(n - 1) } else { head }).to_le_bytes(),
    );
    for (i, (name, base, size, ts)) in modules.iter().enumerate() {
        let mut e = vec![0u8; 0x88];
        put(&mut e, 0, &flink(i).to_le_bytes());
        put(&mut e, 0x30, &base.to_le_bytes());
        put(&mut e, 0x40, &size.to_le_bytes());
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        put(&mut e, 0x58, &(units.len() as u16).to_le_bytes());
        put(&mut e, 0x5A, &(units.len() as u16).to_le_bytes());
        put(&mut e, 0x60, &names_va(i).to_le_bytes());
        put(&mut e, 0x80, &ts.to_le_bytes());
        write(entry_va(i), &e);
        write(names_va(i), &units);
    }
    let rsp = KBASE + 0x20_0000 + 0x1F00;
    let bytes: Vec<u8> = stack.iter().flat_map(|q| q.to_le_bytes()).collect();
    write(rsp, &bytes);
    let mut pages: Vec<(u64, Vec<u8>)> = tables.into_iter().chain(mem).collect();
    pages.sort_by_key(|p| p.0);
    Image {
        pages,
        cr3: pml4 << 12,
        list_head: head,
        rsp,
    }
}

pub fn header(img: &Image, code: u32, params: [u64; 4], dump_type: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..4].copy_from_slice(b"PAGE");
    b[4..8].copy_from_slice(b"DU64");
    put(&mut b, 0x08, &15u32.to_le_bytes());
    put(&mut b, 0x0C, &26100u32.to_le_bytes());
    put(&mut b, 0x10, &img.cr3.to_le_bytes());
    put(&mut b, 0x20, &img.list_head.to_le_bytes());
    put(&mut b, 0x34, &8u32.to_le_bytes());
    put(&mut b, 0x38, &code.to_le_bytes());
    for (i, p) in params.iter().enumerate() {
        put(&mut b, 0x40 + i * 8, &p.to_le_bytes());
    }
    // Context: Rsp at 0x348 + 0x98.
    put(&mut b, 0x348 + 0x98, &img.rsp.to_le_bytes());
    put(&mut b, 0xF98, &dump_type.to_le_bytes());
    let ft: u64 = (1_795_534_200u64 + 11_644_473_600) * 10_000_000;
    put(&mut b, 0xFA8, &ft.to_le_bytes());
    // Up for 3 hours (100 ns units).
    put(&mut b, 0x1030, &(3u64 * 3600 * 10_000_000).to_le_bytes());
    b
}

/// A run-layout dump (type 2): runs grouped from consecutive pages.
pub fn run_dump(img: &Image, code: u32, params: [u64; 4]) -> Vec<u8> {
    let mut b = header(img, code, params, 2);
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (pfn, _) in &img.pages {
        match runs.last_mut() {
            Some((base, count)) if *base + *count == *pfn => *count += 1,
            _ => runs.push((*pfn, 1)),
        }
    }
    put(&mut b, 0x88, &(runs.len() as u32).to_le_bytes());
    put(&mut b, 0x90, &(img.pages.len() as u64).to_le_bytes());
    for (i, (base, count)) in runs.iter().enumerate() {
        put(&mut b, 0x98 + i * 16, &base.to_le_bytes());
        put(&mut b, 0xA0 + i * 16, &count.to_le_bytes());
    }
    for (_, data) in &img.pages {
        b.extend_from_slice(data);
    }
    b
}

/// A bitmap-layout dump (type 5, `SDMP`).
pub fn bitmap_dump(img: &Image, code: u32, params: [u64; 4]) -> Vec<u8> {
    let mut b = header(img, code, params, 5);
    let max = img.pages.iter().map(|p| p.0).max().unwrap_or(0) + 1;
    let bitmap_len = max.div_ceil(8) as usize;
    let first_page = (0x2038 + bitmap_len as u64).div_ceil(4096) * 4096;
    let mut h = vec![0u8; first_page as usize - 0x2000];
    put(&mut h, 0, b"SDMP");
    put(&mut h, 4, b"DUMP");
    put(&mut h, 0x20, &first_page.to_le_bytes());
    put(&mut h, 0x28, &(img.pages.len() as u64).to_le_bytes());
    put(&mut h, 0x30, &max.to_le_bytes());
    for (pfn, _) in &img.pages {
        h[0x38 + (*pfn / 8) as usize] |= 1 << (pfn % 8);
    }
    b.extend_from_slice(&h);
    for (_, data) in &img.pages {
        b.extend_from_slice(data);
    }
    b
}
