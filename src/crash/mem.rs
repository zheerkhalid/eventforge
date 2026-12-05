//! Random access to a dump file's bytes: a slice in tests, the file itself
//! for real dumps (a complete memory dump can be tens of gigabytes, so it is
//! never read whole).

use std::fs::File;

pub trait Source {
    /// Total size in bytes.
    fn size(&self) -> u64;
    /// Fills `buf` from `offset`. False when that range is not all there.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bool;
}

/// Bytes in memory.
pub struct Bytes<'a>(pub &'a [u8]);

impl Source for Bytes<'_> {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(offset) else {
            return false;
        };
        match start
            .checked_add(buf.len())
            .and_then(|end| self.0.get(start..end))
        {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    }
}

/// A file opened for reading.
pub struct FileSource {
    file: File,
    size: u64,
    /// Bytes read so far (a safety cap for damaged dumps).
    pub read: u64,
}

/// No dump analysis reads more than this from one file.
const READ_CAP: u64 = 256 * 1024 * 1024;

impl FileSource {
    pub fn new(file: File) -> std::io::Result<FileSource> {
        let size = file.metadata()?.len();
        Ok(FileSource {
            file,
            size,
            read: 0,
        })
    }
}

impl Source for FileSource {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bool {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.size)
        {
            return false;
        }
        self.read += buf.len() as u64;
        if self.read > READ_CAP {
            return false;
        }
        let mut done = 0usize;
        while done < buf.len() {
            match read_at_os(&self.file, &mut buf[done..], offset + done as u64) {
                Ok(0) => return false,
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    }
}

#[cfg(windows)]
fn read_at_os(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(windows))]
fn read_at_os(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

pub fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_source_bounds() {
        let data = [1u8, 2, 3, 4];
        let mut s = Bytes(&data);
        let mut b = [0u8; 2];
        assert!(s.read_at(2, &mut b));
        assert_eq!(b, [3, 4]);
        assert!(!s.read_at(3, &mut b));
        assert!(!s.read_at(u64::MAX, &mut b));
        assert_eq!(u32_at(&data, 0), Some(0x0403_0201));
        assert_eq!(u32_at(&data, 1), None);
        assert_eq!(u64_at(&data, usize::MAX), None);
    }
}
