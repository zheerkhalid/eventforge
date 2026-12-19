//! Reading memory out of a 64-bit kernel or complete memory dump
//! (`MEMORY.DMP`, live kernel reports): which physical pages the file holds,
//! turning kernel addresses into physical ones through the saved page
//! tables, and from there the loaded-driver list and the crashing thread's
//! stack. No debugger and no symbols are needed.
//!
//! Layouts (public `DUMP_HEADER64` and the bitmap dump header, as also used
//! by kdmp-parser and Volatility):
//! - header: DirectoryTableBase 0x10, PsLoadedModuleList 0x20,
//!   PhysicalMemoryBlock 0x88 (NumberOfRuns u32, NumberOfPages u64 at 0x90,
//!   runs of {BasePage, PageCount} from 0x98), DumpType 0xF98. Run-based
//!   dumps keep their pages from file offset 0x2000, run after run.
//! - bitmap dumps (type 5 and 6): at 0x2000 `SDMP` or `FDMP`, then `DUMP`;
//!   FirstPage (file offset of the first page) 0x2020, Pages (bits) 0x2030,
//!   the bitmap from 0x2038. Page N of physical memory is present when bit N
//!   is set; present pages follow each other from FirstPage.
//! - `KLDR_DATA_TABLE_ENTRY` (64-bit): InLoadOrderLinks 0x00, DllBase 0x30,
//!   SizeOfImage 0x40, BaseDllName {Length u16 0x58, Buffer u64 0x60},
//!   TimeDateStamp 0x80.

use super::mem::{u16_at, u32_at, u64_at, Source};
use crate::model::DumpModule;
use std::collections::HashMap;

const PAGE: u64 = 0x1000;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// The largest run list that fits in the header.
const MAX_RUNS: usize = 42;
/// Bitmaps beyond this (more than 2 TB of memory) are not believed.
const MAX_BITMAP_BYTES: u64 = 64 * 1024 * 1024;

/// Where each physical page lives in the file.
#[derive(Debug)]
enum PhysMap {
    /// (first page number, page count, file offset of the first page).
    Runs(Vec<(u64, u64, u64)>),
    /// One bit per page; `ranks[i]` = set bits before word `i`.
    Bitmap {
        first_page: u64,
        words: Vec<u64>,
        ranks: Vec<u64>,
    },
}

impl PhysMap {
    fn read(header: &[u8], src: &mut dyn Source) -> Option<PhysMap> {
        let size = src.size();
        let mut sig = [0u8; 8];
        if src.read_at(0x2000, &mut sig) && (&sig[0..4] == b"SDMP" || &sig[0..4] == b"FDMP") {
            if &sig[4..8] != b"DUMP" {
                return None;
            }
            let mut hdr = [0u8; 0x38];
            if !src.read_at(0x2000, &mut hdr) {
                return None;
            }
            let first_page = u64_at(&hdr, 0x20)?;
            let pages = u64_at(&hdr, 0x30)?;
            let bytes = pages.div_ceil(8);
            if pages == 0 || bytes > MAX_BITMAP_BYTES || first_page >= size || first_page < 0x2038 {
                return None;
            }
            // The bitmap must be in the file before anything is allocated
            // for it (a damaged header must not cost 64 MB of memory).
            if 0x2038 + bytes > size {
                return None;
            }
            let mut raw = vec![0u8; bytes as usize];
            if !src.read_at(0x2038, &mut raw) {
                return None;
            }
            raw.resize(raw.len().div_ceil(8) * 8, 0);
            let words: Vec<u64> = raw
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c))
                .collect();
            let mut ranks = Vec::with_capacity(words.len());
            let mut total = 0u64;
            for w in &words {
                ranks.push(total);
                total += w.count_ones() as u64;
            }
            // The present pages must fit in the file.
            if first_page.checked_add(total.checked_mul(PAGE)?)? > size {
                return None;
            }
            return Some(PhysMap::Bitmap {
                first_page,
                words,
                ranks,
            });
        }
        let runs = u32_at(header, 0x88)? as usize;
        if runs == 0 || runs > MAX_RUNS {
            return None;
        }
        let mut out = Vec::with_capacity(runs);
        let mut offset = 0x2000u64;
        for i in 0..runs {
            let base = u64_at(header, 0x98 + i * 16)?;
            let count = u64_at(header, 0xA0 + i * 16)?;
            if count == 0 {
                continue;
            }
            out.push((base, count, offset));
            offset = offset.checked_add(count.checked_mul(PAGE)?)?;
        }
        if out.is_empty() || offset > size {
            return None;
        }
        Some(PhysMap::Runs(out))
    }

    fn file_offset(&self, page: u64) -> Option<u64> {
        match self {
            PhysMap::Runs(runs) => runs.iter().find_map(|&(base, count, off)| {
                (page >= base && page - base < count).then(|| off + (page - base) * PAGE)
            }),
            PhysMap::Bitmap {
                first_page,
                words,
                ranks,
            } => {
                let w = usize::try_from(page / 64).ok()?;
                let bit = page % 64;
                let word = *words.get(w)?;
                if word & (1 << bit) == 0 {
                    return None;
                }
                let below = (word & ((1u64 << bit) - 1)).count_ones() as u64;
                Some(first_page + (ranks[w] + below) * PAGE)
            }
        }
    }
}

/// Kernel memory as seen through the dump.
pub struct Kernel<'a> {
    src: &'a mut dyn Source,
    map: PhysMap,
    cr3: u64,
    pages: HashMap<u64, Option<Box<[u8]>>>,
}

impl<'a> Kernel<'a> {
    /// `header` is the first 0x2000 bytes of a 64-bit dump.
    pub fn open(header: &[u8], src: &'a mut dyn Source) -> Option<Kernel<'a>> {
        let cr3 = u64_at(header, 0x10)? & ADDR_MASK;
        if cr3 == 0 {
            return None;
        }
        let map = PhysMap::read(header, src)?;
        Some(Kernel {
            src,
            map,
            cr3,
            pages: HashMap::new(),
        })
    }

    fn page(&mut self, page: u64) -> Option<&[u8]> {
        if !self.pages.contains_key(&page) {
            if self.pages.len() > 4096 {
                self.pages.clear();
            }
            let data = self.map.file_offset(page).and_then(|off| {
                let mut buf = vec![0u8; PAGE as usize].into_boxed_slice();
                self.src.read_at(off, &mut buf).then_some(buf)
            });
            self.pages.insert(page, data);
        }
        self.pages.get(&page)?.as_deref()
    }

    fn phys_u64(&mut self, pa: u64) -> Option<u64> {
        let page = self.page(pa / PAGE)?;
        u64_at(page, (pa % PAGE) as usize)
    }

    /// The physical address behind a kernel virtual address (4-level x64
    /// paging, with 1 GB and 2 MB large pages). None when not present.
    pub fn translate(&mut self, va: u64) -> Option<u64> {
        let idx = |shift: u32| (va >> shift) & 0x1FF;
        let pml4e = self.phys_u64(self.cr3 + idx(39) * 8)?;
        if pml4e & 1 == 0 {
            return None;
        }
        let pdpte = self.phys_u64((pml4e & ADDR_MASK) + idx(30) * 8)?;
        if pdpte & 1 == 0 {
            return None;
        }
        if pdpte & 0x80 != 0 {
            return Some((pdpte & 0x000F_FFFF_C000_0000) | (va & 0x3FFF_FFFF));
        }
        let pde = self.phys_u64((pdpte & ADDR_MASK) + idx(21) * 8)?;
        if pde & 1 == 0 {
            return None;
        }
        if pde & 0x80 != 0 {
            return Some((pde & 0x000F_FFFF_FFE0_0000) | (va & 0x1F_FFFF));
        }
        let pte = self.phys_u64((pde & ADDR_MASK) + idx(12) * 8)?;
        if pte & 1 == 0 {
            return None;
        }
        Some((pte & ADDR_MASK) | (va & 0xFFF))
    }

    /// Reads kernel virtual memory; false if any page is missing.
    pub fn read(&mut self, va: u64, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let Some(addr) = va.checked_add(done as u64) else {
                return false;
            };
            let Some(pa) = self.translate(addr) else {
                return false;
            };
            let in_page = (PAGE - pa % PAGE) as usize;
            let n = in_page.min(buf.len() - done);
            let Some(page) = self.page(pa / PAGE) else {
                return false;
            };
            let start = (pa % PAGE) as usize;
            buf[done..done + n].copy_from_slice(&page[start..start + n]);
            done += n;
        }
        true
    }

    fn u64v(&mut self, va: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read(va, &mut b).then(|| u64::from_le_bytes(b))
    }

    /// Walks the loaded-module list that starts at `head`
    /// (PsLoadedModuleList). None when it does not look right.
    pub fn modules(&mut self, head: u64) -> Option<Vec<DumpModule>> {
        if head < 0xFFFF_8000_0000_0000 {
            return None;
        }
        let mut out = Vec::new();
        let mut cur = self.u64v(head)?;
        let mut seen = std::collections::HashSet::new();
        while cur != head {
            if out.len() >= 2048 || !seen.insert(cur) || cur < 0xFFFF_8000_0000_0000 {
                return None;
            }
            let mut e = [0u8; 0x88];
            if !self.read(cur, &mut e) {
                return None;
            }
            let base = u64_at(&e, 0x30)?;
            let size = u32_at(&e, 0x40)?;
            let len = u16_at(&e, 0x58)? as usize;
            let buffer = u64_at(&e, 0x60)?;
            let timestamp = u32_at(&e, 0x80)?;
            let name = if (2..=520).contains(&len) && len.is_multiple_of(2) {
                let mut raw = vec![0u8; len];
                if self.read(buffer, &mut raw) {
                    let units: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    String::from_utf16(&units).unwrap_or_default()
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            out.push(DumpModule {
                name,
                base,
                size,
                timestamp,
            });
            cur = u64_at(&e, 0)?;
        }
        super::parse::validate_modules(out)
    }

    /// The stack from `rsp` upward as 64-bit values, up to `max` bytes or
    /// the first page that is not in the dump.
    pub fn stack(&mut self, rsp: u64, max: usize) -> Vec<u64> {
        let mut out = Vec::new();
        if rsp < 0xFFFF_8000_0000_0000 {
            return out;
        }
        let mut va = rsp & !7;
        let end = va.saturating_add(max as u64);
        while va < end {
            let chunk = ((PAGE - va % PAGE).min(end - va)) as usize;
            let mut buf = vec![0u8; chunk];
            if !self.read(va, &mut buf) {
                break;
            }
            out.extend(
                buf.as_chunks::<8>()
                    .0
                    .iter()
                    .map(|c| u64::from_le_bytes(*c)),
            );
            va += chunk as u64;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash::mem::Bytes;
    use crate::crash::synth::{bitmap_dump, image, run_dump, KBASE};

    const MODS: &[(&str, u64, u32, u32)] = &[
        (
            "ntoskrnl.exe",
            0xFFFF_F801_0000_0000,
            0x0100_0000,
            0x1234_5678,
        ),
        ("hal.dll", 0xFFFF_F801_0200_0000, 0x0010_0000, 0x2234_5678),
        (
            "fakegpu.sys",
            0xFFFF_F801_2000_0000,
            0x0080_0000,
            0x6500_0000,
        ),
    ];

    #[test]
    fn walks_modules_and_stack_in_both_layouts() {
        let stack = [0u64, 0xFFFF_F801_2000_1234, 42, 0xFFFF_F801_0000_9999];
        let img = image(MODS, &stack);
        for dump in [
            run_dump(&img, 0x7E, [0; 4]),
            bitmap_dump(&img, 0x7E, [0; 4]),
        ] {
            let header = &dump[..0x2000];
            let mut src = Bytes(&dump);
            let mut k = Kernel::open(header, &mut src).expect("opens");
            assert_eq!(k.translate(KBASE + 0x123), Some((0x100 << 12) | 0x123));
            assert_eq!(k.translate(KBASE + 0x20_0010), Some(0x40_0010));
            assert_eq!(k.translate(KBASE + 0x40_0000), None);
            let mods = k.modules(img.list_head).expect("module list");
            assert_eq!(mods.len(), 3);
            assert_eq!(mods[2].name, "fakegpu.sys");
            assert_eq!(mods[2].timestamp, 0x6500_0000);
            let s = k.stack(img.rsp, 0x1000);
            assert_eq!(&s[..4], &stack);
        }
    }

    #[test]
    fn rejects_broken_maps_and_lists() {
        let img = image(MODS, &[]);
        let mut dump = run_dump(&img, 0x7E, [0; 4]);
        // Too many runs.
        dump[0x88..0x8C].copy_from_slice(&100u32.to_le_bytes());
        let header = dump[..0x2000].to_vec();
        let mut src = Bytes(&dump);
        assert!(Kernel::open(&header, &mut src).is_none());

        // A list that loops back on itself is refused.
        let img = image(MODS, &[]);
        let mut dump = run_dump(&img, 0x7E, [0; 4]);
        let header = dump[..0x2000].to_vec();
        {
            let mut src = Bytes(&dump);
            let mut k = Kernel::open(&header, &mut src).unwrap();
            let pa = k.translate(KBASE + 0x100 + 2 * 0x100).unwrap();
            let off = (0x2000
                + img.pages.iter().position(|p| p.0 == pa >> 12).unwrap() as u64 * 4096
                + (pa & 0xFFF)) as usize;
            dump[off..off + 8].copy_from_slice(&(KBASE + 0x100).to_le_bytes());
        }
        let mut src = Bytes(&dump);
        let mut k = Kernel::open(&header, &mut src).unwrap();
        assert!(k.modules(img.list_head).is_none());
        // Truncated file: the bitmap's pages are not all there.
        let img = image(MODS, &[]);
        let dump = bitmap_dump(&img, 0x7E, [0; 4]);
        let cut = &dump[..dump.len() - 4096];
        let mut src = Bytes(cut);
        assert!(Kernel::open(&dump[..0x2000], &mut src).is_none());
    }
}
