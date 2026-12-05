//! Finding crash dump files: `C:\Windows\Minidump\*.dmp`,
//! `C:\Windows\MEMORY.DMP`, `C:\Windows\LiveKernelReports\**\*.dmp`, or any
//! folder or file the user picks (also a network share such as
//! `\\PC\ADMIN$\Minidump`). What is inside each is read by `crate::crash`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::crash::mem::FileSource;
use crate::model::{CrashDump, SourceStatus};

/// At most this many dump files are looked into (newest first).
const MAX_DUMPS: usize = 60;

/// Scans the standard dump locations for dumps written at or after `since`.
pub fn scan_default(since: i64) -> (Vec<CrashDump>, SourceStatus) {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut found = Found::default();
    found.folder(&windows.join("Minidump"), 0, false);
    found.file(&windows.join("MEMORY.DMP"), false);
    found.folder(&windows.join("LiveKernelReports"), 1, true);
    found.read(since, "Crash dumps")
}

/// Reads the dumps in a folder (and two levels of subfolders) or one file.
pub fn scan_path(path: &Path) -> (Vec<CrashDump>, SourceStatus) {
    let mut found = Found::default();
    if path.is_dir() {
        found.folder(path, 2, false);
    } else {
        found.file(path, false);
        if found.files.is_empty() && !found.denied {
            found.failed += 1;
        }
    }
    found.read(0, "Crash dumps")
}

#[derive(Default)]
struct Found {
    /// (path, modified time, from LiveKernelReports)
    files: Vec<(PathBuf, i64, bool)>,
    denied: bool,
    failed: usize,
}

fn modified(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Found {
    fn file(&mut self, path: &Path, live: bool) {
        match fs::metadata(path) {
            Ok(m) if m.is_file() => self.files.push((path.to_path_buf(), modified(&m), live)),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.kind() == ErrorKind::PermissionDenied => self.denied = true,
            Err(_) => self.failed += 1,
        }
    }

    fn folder(&mut self, dir: &Path, depth: u32, live: bool) {
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(meta) = entry.metadata() else { continue };
                    if meta.is_dir() {
                        if depth > 0 {
                            self.folder(&path, depth - 1, live);
                        }
                    } else if path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
                    {
                        self.files.push((path, modified(&meta), live));
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.kind() == ErrorKind::PermissionDenied => self.denied = true,
            Err(_) => self.failed += 1,
        }
    }

    fn read(mut self, since: i64, name: &str) -> (Vec<CrashDump>, SourceStatus) {
        let mut status = SourceStatus {
            name: name.into(),
            ..Default::default()
        };
        self.files.retain(|f| f.1 >= since);
        self.files.sort_by_key(|f| std::cmp::Reverse(f.1));
        self.files.truncate(MAX_DUMPS);
        let mut dumps = Vec::new();
        for (path, time, live) in &self.files {
            match read_dump(path, *time, *live) {
                Ok(d) => dumps.push(d),
                Err(Failure::Denied) => self.denied = true,
                Err(Failure::Unreadable) => self.failed += 1,
            }
        }
        dumps.sort_by_key(|d| std::cmp::Reverse(d.crash_time.unwrap_or(d.file_time)));
        status.read = dumps.len();
        if self.denied {
            status.problem = Some("Needs administrator".into());
            status.needs_admin = true;
        } else if self.failed > 0 {
            status.problem = Some(if self.failed == 1 {
                "1 dump file could not be read".into()
            } else {
                format!("{} dump files could not be read", self.failed)
            });
        }
        (dumps, status)
    }
}

enum Failure {
    Denied,
    Unreadable,
}

fn read_dump(path: &Path, file_time: i64, live: bool) -> Result<CrashDump, Failure> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(Failure::Denied),
        Err(_) => return Err(Failure::Unreadable),
    };
    let mut src = FileSource::new(file).map_err(|_| Failure::Unreadable)?;
    let size = crate::crash::mem::Source::size(&src);
    let mut dump = crate::crash::parse::read(&mut src).ok_or(Failure::Unreadable)?;
    dump.file = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    dump.size = size;
    dump.file_time = file_time;
    dump.live = live;
    Ok(dump)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("eventforge-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_missing_folder_is_fine() {
        let (dumps, status) = scan_path(&std::env::temp_dir().join("eventforge-no-such-dir-4f2a"));
        assert!(dumps.is_empty());
        assert_eq!(
            status.problem.as_deref(),
            Some("1 dump file could not be read")
        );
        let mut f = Found::default();
        f.folder(
            &std::env::temp_dir().join("eventforge-no-such-dir-4f2a"),
            1,
            false,
        );
        let (dumps, status) = f.read(0, "Crash dumps");
        assert!(dumps.is_empty());
        assert_eq!(status.problem, None);
    }

    #[test]
    fn scans_a_folder_of_synthetic_dumps() {
        use crate::crash::synth::{triage, DRIVERS};
        let dir = temp_dir("dumps");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(
            dir.join("a.dmp"),
            triage(0xD1, [0, 2, 0, 0xFFFF_F800_2000_0400], DRIVERS, &[]),
        )
        .unwrap();
        fs::write(
            dir.join("sub").join("b.DMP"),
            triage(0x133, [0; 4], DRIVERS, &[0xFFFF_F800_1000_0010]),
        )
        .unwrap();
        fs::write(dir.join("notes.txt"), b"not a dump").unwrap();
        fs::write(dir.join("broken.dmp"), b"PAGEDU64 too short").unwrap();
        let (dumps, status) = scan_path(&dir);
        assert_eq!(dumps.len(), 2);
        assert_eq!(
            status.problem.as_deref(),
            Some("1 dump file could not be read")
        );
        let a = dumps.iter().find(|d| d.file == "a.dmp").unwrap();
        assert_eq!(a.fault_module.as_deref(), Some("fakegpu.sys"));
        assert!(a.size > 0 && !a.live);
        // One file on its own.
        let (one, _) = scan_path(&dir.join("a.dmp"));
        assert_eq!(one.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
