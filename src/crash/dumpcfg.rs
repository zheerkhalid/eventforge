//! Is Windows set up to save crash information? Reads the crash dump and
//! page file settings and says, in plain words, what is fine and what would
//! stop the next blue screen from being explained. Two settings can be
//! changed, only when the user asks, confirms and runs as administrator;
//! nothing here changes anything on its own.

/// The settings as read from the registry (and a few facts about the PC).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DumpConfig {
    /// `CrashControl\CrashDumpEnabled`: 0 none, 1 complete, 2 kernel,
    /// 3 small, 7 automatic. None when it could not be read.
    pub dump_kind: Option<u32>,
    /// `CrashControl\AlwaysKeepMemoryDump`.
    pub always_keep: Option<u32>,
    /// `CrashControl\AutoReboot`.
    pub auto_reboot: Option<u32>,
    /// `Memory Management\PagingFiles`, one entry per page file. None when
    /// it could not be read; an empty list means no page file.
    pub paging_files: Option<Vec<String>>,
    /// The drive Windows is on, e.g. "C:".
    pub system_drive: String,
    /// Installed memory in bytes.
    pub ram: u64,
    /// Free space on the system drive in bytes.
    pub system_free: Option<u64>,
    /// A dedicated dump file is set (`CrashControl\DedicatedDumpFile`).
    pub dedicated_file: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Good,
    Warn,
    Bad,
}

/// Something EventForge can change for the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// Set "Write debugging information" to "Automatic memory dump".
    TurnOnDumps,
    /// Stop Windows deleting the big dump file when disk space is low.
    KeepDumps,
    /// Open Windows' own "Startup and Recovery" / "Virtual memory" window.
    OpenSettings,
}

impl Fix {
    pub fn button(self) -> &'static str {
        match self {
            Fix::TurnOnDumps => "Turn on crash dumps",
            Fix::KeepDumps => "Keep crash dumps",
            Fix::OpenSettings => "Open Windows' settings",
        }
    }

    /// What will change, for the confirmation.
    pub fn confirm(self) -> &'static str {
        match self {
            Fix::TurnOnDumps => "EventForge will set \"Write debugging information\" to \"Automatic memory dump\" (Windows' default). It takes effect after the next restart.",
            Fix::KeepDumps => "EventForge will tell Windows to keep the memory dump file even when disk space is low (the setting Windows calls AlwaysKeepMemoryDump). You can delete old dumps yourself at any time.",
            Fix::OpenSettings => "Opens Windows' System Properties > Advanced, where you can change startup and recovery and the page file under Performance > Settings > Advanced > Virtual memory.",
        }
    }

    /// Whether this fix writes a setting (and so needs administrator).
    pub fn writes(self) -> bool {
        !matches!(self, Fix::OpenSettings)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub state: State,
    pub title: String,
    pub detail: String,
    pub fix: Option<Fix>,
}

fn check(state: State, title: &str, detail: impl Into<String>, fix: Option<Fix>) -> Check {
    Check {
        state,
        title: title.into(),
        detail: detail.into(),
        fix,
    }
}

const GB: u64 = 1024 * 1024 * 1024;

/// Plain name of a CrashDumpEnabled value.
pub fn kind_name(v: u32) -> &'static str {
    match v {
        0 => "nothing",
        1 => "a complete memory dump",
        2 => "a kernel memory dump",
        3 => "a small memory dump",
        7 => "an automatic memory dump",
        _ => "a memory dump",
    }
}

/// A page file entry: (path, initial MB, maximum MB); sizes 0 = system
/// managed. `?:\pagefile.sys` means system managed on every drive.
pub fn parse_paging_file(entry: &str) -> Option<(String, u64, u64)> {
    let mut parts = entry.split_whitespace();
    let path = parts.next()?.to_string();
    let min = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let max = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    Some((path, min, max))
}

/// What the settings mean for crash information, most important first.
pub fn evaluate(c: &DumpConfig) -> Vec<Check> {
    let mut out = Vec::new();
    let kind = c.dump_kind;
    match kind {
        None => out.push(check(
            State::Warn,
            "Crash dump setting could not be read",
            "EventForge could not read how Windows is set to save crash information.",
            Some(Fix::OpenSettings),
        )),
        Some(0) => out.push(check(
            State::Bad,
            "Windows is set not to save crash information",
            "When the next blue screen happens, Windows will not write a crash dump, so nobody can tell which driver caused it. Windows' default is \"Automatic memory dump\".",
            Some(Fix::TurnOnDumps),
        )),
        Some(3) => out.push(check(
            State::Good,
            "Windows saves a small crash dump",
            "Each blue screen leaves a small dump in the Minidump folder. That is enough for EventForge to name the driver in most cases.",
            None,
        )),
        Some(v) => out.push(check(
            State::Good,
            "Windows saves crash information",
            format!(
                "Each blue screen leaves {} (MEMORY.DMP) and a small dump in the Minidump folder.",
                kind_name(v)
            ),
            None,
        )),
    }
    let dumps_on = kind.is_some_and(|k| k != 0);

    if dumps_on && !c.dedicated_file {
        match &c.paging_files {
            None => {}
            Some(files) if files.iter().all(|f| f.trim().is_empty()) => out.push(check(
                State::Bad,
                "There is no page file",
                "Windows writes crash information into the page file first. Without one, blue screens usually leave no dump. Let Windows manage the page file size (Virtual memory settings).",
                Some(Fix::OpenSettings),
            )),
            Some(files) => {
                let entries: Vec<(String, u64, u64)> =
                    files.iter().filter_map(|f| parse_paging_file(f)).collect();
                let drive = c.system_drive.to_ascii_lowercase();
                let on_system = entries.iter().find(|(p, _, _)| {
                    let l = p.to_ascii_lowercase();
                    l.starts_with("?:") || (!drive.is_empty() && l.starts_with(&drive))
                });
                match on_system {
                    None => out.push(check(
                        State::Warn,
                        "No page file on the Windows drive",
                        format!(
                            "The page file is not on {}, where Windows needs it to save crash information. Add a system-managed page file on {} in the Virtual memory settings.",
                            if c.system_drive.is_empty() { "the Windows drive" } else { &c.system_drive },
                            if c.system_drive.is_empty() { "that drive" } else { &c.system_drive },
                        ),
                        Some(Fix::OpenSettings),
                    )),
                    Some((_, _, max)) if *max > 0 => {
                        let need_mb = match kind {
                            Some(1) => c.ram / (1024 * 1024) + 257,
                            Some(2) | Some(7) | Some(5) => (c.ram / (1024 * 1024) / 3).max(800),
                            _ => 2,
                        };
                        if *max < need_mb {
                            out.push(check(
                                State::Warn,
                                "The page file may be too small",
                                format!(
                                    "Its maximum is {max} MB, but {} needs about {need_mb} MB on this PC. Windows may save only part of the information, or none. Choose \"System managed size\".",
                                    kind_name(kind.unwrap_or(7))
                                ),
                                Some(Fix::OpenSettings),
                            ));
                        } else {
                            out.push(check(State::Good, "Page file is set up", format!("A page file of up to {max} MB is on the Windows drive."), None));
                        }
                    }
                    Some(_) => out.push(check(
                        State::Good,
                        "Page file is set up",
                        "Windows manages the page file size on the Windows drive.",
                        None,
                    )),
                }
            }
        }
    }

    let big = matches!(kind, Some(1 | 2 | 7));
    if big && c.always_keep != Some(1) {
        if let Some(free) = c.system_free {
            if free < 25 * GB {
                out.push(check(
                    State::Warn,
                    "Windows may delete the memory dump to save space",
                    format!(
                        "The Windows drive has {:.0} GB free. Below 25 GB, Windows deletes MEMORY.DMP after a crash (small dumps are kept).",
                        free as f64 / GB as f64
                    ),
                    Some(Fix::KeepDumps),
                ));
            }
        }
    }
    if c.auto_reboot == Some(0) {
        out.push(check(
            State::Good,
            "The blue screen stays on screen",
            "Windows is set not to restart by itself after a blue screen, so you can read the stop code. Restart by hand when you are done.",
            None,
        ));
    }
    out
}

/// Reads the settings from this PC (read only).
pub fn read() -> DumpConfig {
    let mut c = DumpConfig {
        system_drive: std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()),
        ..Default::default()
    };
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(k) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Control\CrashControl") {
            c.dump_kind = k.get_value::<u32, _>("CrashDumpEnabled").ok();
            c.always_keep = k.get_value::<u32, _>("AlwaysKeepMemoryDump").ok();
            c.auto_reboot = k.get_value::<u32, _>("AutoReboot").ok();
            c.dedicated_file = k
                .get_value::<String, _>("DedicatedDumpFile")
                .is_ok_and(|s| !s.trim().is_empty());
        }
        if let Ok(k) =
            hklm.open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management")
        {
            c.paging_files = k.get_value::<Vec<String>, _>("PagingFiles").ok();
        }
        c.ram = crate::crash::sysinfo::ram_bytes();
        c.system_free = free_space(&format!("{}\\", c.system_drive));
    }
    c
}

#[cfg(windows)]
fn free_space(root: &str) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let w = crate::sys::wide(root);
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path and a local out value.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(w.as_ptr()), Some(&mut free), None, None).ok()? };
    Some(free)
}

/// Applies a fix. Writing needs administrator rights; the caller has asked
/// the user to confirm. Never called by tests.
pub fn apply(fix: Fix) -> Result<(), String> {
    match fix {
        Fix::OpenSettings => {
            #[cfg(windows)]
            {
                let exe = std::path::Path::new(
                    &std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
                )
                .join("System32")
                .join("SystemPropertiesAdvanced.exe");
                std::process::Command::new(exe)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("Could not open Windows' settings: {e}"))
            }
            #[cfg(not(windows))]
            Err("Not available".into())
        }
        Fix::TurnOnDumps | Fix::KeepDumps => {
            #[cfg(windows)]
            {
                use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
                use winreg::RegKey;
                if !crate::sys::is_elevated() {
                    return Err("This needs EventForge to run as administrator.".into());
                }
                let key = RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey_with_flags(
                        r"SYSTEM\CurrentControlSet\Control\CrashControl",
                        KEY_SET_VALUE,
                    )
                    .map_err(|e| format!("Windows did not allow the change: {e}"))?;
                let (name, value) = if fix == Fix::TurnOnDumps {
                    ("CrashDumpEnabled", 7u32)
                } else {
                    ("AlwaysKeepMemoryDump", 1u32)
                };
                key.set_value(name, &value)
                    .map_err(|e| format!("Windows did not allow the change: {e}"))
            }
            #[cfg(not(windows))]
            Err("Not available".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(kind: u32) -> DumpConfig {
        DumpConfig {
            dump_kind: Some(kind),
            always_keep: None,
            auto_reboot: Some(1),
            paging_files: Some(vec![r"?:\pagefile.sys".into()]),
            system_drive: "C:".into(),
            ram: 16 * GB,
            system_free: Some(200 * GB),
            dedicated_file: false,
        }
    }

    fn worst(checks: &[Check]) -> State {
        checks.iter().map(|c| c.state).max().unwrap_or(State::Good)
    }

    #[test]
    fn default_setup_is_fine() {
        let checks = evaluate(&cfg(7));
        assert_eq!(worst(&checks), State::Good, "{checks:?}");
        assert!(checks[0].detail.contains("automatic memory dump"));
    }

    #[test]
    fn dumps_off_offers_the_fix() {
        let checks = evaluate(&cfg(0));
        assert_eq!(checks[0].state, State::Bad);
        assert_eq!(checks[0].fix, Some(Fix::TurnOnDumps));
        // With dumps off, the page file is not judged.
        assert_eq!(checks.len(), 1);
    }

    #[test]
    fn page_file_problems() {
        let mut c = cfg(2);
        c.paging_files = Some(vec![]);
        let checks = evaluate(&c);
        assert!(checks
            .iter()
            .any(|x| x.state == State::Bad && x.title.contains("no page file")));

        c.paging_files = Some(vec![r"D:\pagefile.sys 0 0".into()]);
        assert!(evaluate(&c)
            .iter()
            .any(|x| x.title.contains("Windows drive")));

        c.paging_files = Some(vec![r"C:\pagefile.sys 512 1024".into()]);
        let checks = evaluate(&c);
        let small = checks
            .iter()
            .find(|x| x.title.contains("too small"))
            .unwrap();
        assert!(small.detail.contains("5461 MB"), "{}", small.detail);

        c.paging_files = Some(vec![r"c:\pagefile.sys 8192 16384".into()]);
        assert_eq!(worst(&evaluate(&c)), State::Good);

        // A small dump needs almost nothing.
        let mut c = cfg(3);
        c.paging_files = Some(vec![r"C:\pagefile.sys 16 16".into()]);
        assert_eq!(worst(&evaluate(&c)), State::Good);
        // A dedicated dump file makes the page file irrelevant.
        let mut c = cfg(7);
        c.paging_files = Some(vec![]);
        c.dedicated_file = true;
        assert_eq!(worst(&evaluate(&c)), State::Good);
    }

    #[test]
    fn low_disk_space_warns_about_deletion() {
        let mut c = cfg(7);
        c.system_free = Some(10 * GB);
        let checks = evaluate(&c);
        let w = checks
            .iter()
            .find(|x| x.fix == Some(Fix::KeepDumps))
            .unwrap();
        assert!(w.detail.contains("10 GB"));
        c.always_keep = Some(1);
        assert!(evaluate(&c).iter().all(|x| x.fix != Some(Fix::KeepDumps)));
        // Small dumps only: nothing to delete.
        let mut c = cfg(3);
        c.system_free = Some(GB);
        assert!(evaluate(&c).iter().all(|x| x.fix != Some(Fix::KeepDumps)));
    }

    #[test]
    fn paging_file_entries() {
        assert_eq!(
            parse_paging_file(r"C:\pagefile.sys 1024 4096"),
            Some((r"C:\pagefile.sys".into(), 1024, 4096))
        );
        assert_eq!(
            parse_paging_file(r"?:\pagefile.sys"),
            Some((r"?:\pagefile.sys".into(), 0, 0))
        );
        assert_eq!(parse_paging_file("   "), None);
        assert!(!Fix::OpenSettings.writes());
        assert!(Fix::TurnOnDumps.writes());
    }
}
