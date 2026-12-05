//! The verdict on one crash: which driver most likely caused it and how sure
//! that is, or that it looks like hardware. Made from the stop code, the
//! module holding the crash address and the drivers on the crashing task's
//! stack; no symbols are needed.

use crate::kb::drivers;
use crate::model::{Confidence, CrashDump};

/// Stop codes raised by the hardware itself.
fn reported_by_hardware(code: u32) -> bool {
    matches!(code & 0x0FFF_FFFF, 0x124 | 0x9C | 0x101)
}

/// Fills `driver`, `confidence`, `suspects`, `hardware` and `driver_note`.
/// `is_windows` tells Windows' own files from added drivers.
pub fn decide(d: &mut CrashDump, is_windows: &dyn Fn(&str) -> bool) {
    d.driver = None;
    d.confidence = None;
    d.suspects.clear();
    let info = crate::kb::bugcheck(d.bugcheck);
    let hardware_code = info.is_some_and(|b| b.hardware);
    d.hardware = false;

    // Added drivers on the stack: (name, hits, first position).
    let mut tally: Vec<(String, usize, usize)> = Vec::new();
    for (i, name) in d.stack_modules.iter().enumerate() {
        if is_windows(name) {
            continue;
        }
        match tally.iter_mut().find(|t| t.0.eq_ignore_ascii_case(name)) {
            Some(t) => t.1 += 1,
            None => tally.push((name.clone(), 1, i)),
        }
    }
    let total: usize = tally.iter().map(|t| t.1).sum();

    if reported_by_hardware(d.bugcheck) {
        d.hardware = true;
        d.driver_note = if d.bugcheck & 0x0FFF_FFFF == 0x101 {
            "One processor core stopped answering. This is usually the processor, its cooling or power, the firmware (BIOS/UEFI) or an unstable overclock, rarely a driver.".into()
        } else {
            "This stop code is sent by the hardware itself (the processor, memory or another part reported an error it could not fix), so no driver is blamed.".into()
        };
        d.suspects = tally.iter().take(5).map(|t| t.0.clone()).collect();
        return;
    }

    if let Some(f) = d.fault_module.clone() {
        if !is_windows(&f) {
            d.driver_note = format!(
                "The code address in the stop code's details is inside {f}, so the crash happened in its own code."
            );
            d.suspects = tally
                .iter()
                .filter(|t| !t.0.eq_ignore_ascii_case(&f))
                .take(5)
                .map(|t| t.0.clone())
                .collect();
            d.driver = Some(f);
            d.confidence = Some(Confidence::High);
            return;
        }
    }

    if d.modules.is_empty() {
        d.driver_note = if d.depth.is_empty() {
            "The dump's driver list could not be read, so no driver is named.".into()
        } else {
            format!("{}, so no driver is named.", d.depth.trim_end_matches('.'))
        };
        d.hardware = hardware_code;
        return;
    }

    let mut ordered = tally.clone();
    ordered.sort_by_key(|t| t.2);
    if let Some(top) = ordered.first() {
        let most = tally.iter().map(|t| t.1).max().unwrap_or(0);
        let stands_out = tally.len() == 1 || (top.1 == most && top.1 >= 2 && top.1 * 2 > total);
        let others: Vec<String> = ordered
            .iter()
            .skip(1)
            .take(5)
            .map(|t| t.0.clone())
            .collect();
        let windows_part = match &d.fault_module {
            Some(f) => format!("The crash address is inside Windows' own {f}, but "),
            None => String::new(),
        };
        if stands_out && !hardware_code {
            d.driver_note = format!(
                "{}{} was the first {} found on the crashing task's stack ({} time{}).",
                windows_part,
                top.0,
                if tally.len() == 1 {
                    "and only added driver"
                } else {
                    "and busiest added driver"
                },
                top.1,
                if top.1 == 1 { "" } else { "s" }
            );
            d.driver = Some(top.0.clone());
            d.confidence = Some(Confidence::Medium);
            d.suspects = others;
        } else {
            d.suspects = ordered.iter().take(5).map(|t| t.0.clone()).collect();
            d.hardware = hardware_code;
            d.driver_note = if hardware_code {
                format!(
                    "This stop code often comes from hardware (memory, disk). Added drivers active at the time: {}.",
                    d.suspects.join(", ")
                )
            } else {
                format!(
                    "Several added drivers were active when Windows stopped and none stands out: {}.",
                    d.suspects.join(", ")
                )
            };
        }
        return;
    }

    d.hardware = hardware_code;
    d.driver_note = match &d.fault_module {
        Some(f) => format!(
            "The crash happened inside Windows' own {f} and no added driver was on the crashing task's stack. The cause may be hardware (memory, overheating) or a driver that damaged memory earlier."
        ),
        None if info.is_some_and(|b| b.address_param.is_some()) => {
            "No added driver was found on the crashing task's stack, and the crash address is not inside any listed driver.".into()
        }
        None => {
            "This stop code does not point at one driver's code, and no added driver was found on the crashing task's stack.".into()
        }
    };
}

/// The default test for Windows' own files: the built-in list only.
pub fn builtin_windows(name: &str) -> bool {
    drivers::is_windows(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DumpModule;

    fn dump(code: u32, fault: Option<&str>, stack: &[&str]) -> CrashDump {
        CrashDump {
            bugcheck: code,
            fault_module: fault.map(str::to_string),
            stack_modules: stack.iter().map(|s| s.to_string()).collect(),
            modules: vec![DumpModule {
                name: "ntoskrnl.exe".into(),
                base: 0xFFFF_F800_0000_0000,
                size: 0x100_0000,
                timestamp: 0,
            }],
            depth: "Read 1 loaded drivers.".into(),
            ..Default::default()
        }
    }

    #[test]
    fn fault_in_an_added_driver_is_very_likely() {
        let mut d = dump(
            0xD1,
            Some("fakenet.sys"),
            &["ntoskrnl.exe", "fakenet.sys", "fakeusb.sys"],
        );
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver.as_deref(), Some("fakenet.sys"));
        assert_eq!(d.confidence, Some(Confidence::High));
        assert_eq!(d.suspects, ["fakeusb.sys"]);
        assert!(!d.hardware);
    }

    #[test]
    fn one_added_driver_on_the_stack_is_likely() {
        let mut d = dump(
            0x3B,
            Some("ntoskrnl.exe"),
            &["ntoskrnl.exe", "fakegpu.sys", "ntoskrnl.exe"],
        );
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver.as_deref(), Some("fakegpu.sys"));
        assert_eq!(d.confidence, Some(Confidence::Medium));
        assert!(d.driver_note.contains("Windows' own ntoskrnl.exe"));
    }

    #[test]
    fn a_busy_first_driver_stands_out() {
        let mut d = dump(
            0x133,
            None,
            &["fakegpu.sys", "fakeaudio.sys", "fakegpu.sys", "fakegpu.sys"],
        );
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver.as_deref(), Some("fakegpu.sys"));
        assert_eq!(d.confidence, Some(Confidence::Medium));
        assert_eq!(d.suspects, ["fakeaudio.sys"]);
    }

    #[test]
    fn several_drivers_are_only_possible() {
        let mut d = dump(
            0x133,
            None,
            &[
                "fakegpu.sys",
                "fakeaudio.sys",
                "fakeaudio.sys",
                "fakenet.sys",
            ],
        );
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver, None);
        assert_eq!(d.suspects, ["fakegpu.sys", "fakeaudio.sys", "fakenet.sys"]);
        assert!(d.driver_note.contains("none stands out"));
    }

    #[test]
    fn hardware_codes_blame_no_driver() {
        let mut d = dump(0x124, None, &["fakegpu.sys"]);
        decide(&mut d, &builtin_windows);
        assert!(d.hardware);
        assert_eq!(d.driver, None);
        // A memory stop code with a single added driver: only possible.
        let mut d = dump(0x1A, None, &["fakegpu.sys"]);
        decide(&mut d, &builtin_windows);
        assert!(d.hardware);
        assert_eq!(d.driver, None);
        assert_eq!(d.suspects, ["fakegpu.sys"]);
    }

    #[test]
    fn windows_only_and_unreadable() {
        let mut d = dump(0x3B, Some("ntoskrnl.exe"), &["ntoskrnl.exe", "ntfs.sys"]);
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver, None);
        assert!(d.driver_note.contains("Windows' own ntoskrnl.exe"));
        let mut d = dump(0xD1, None, &[]);
        d.modules.clear();
        d.depth =
            "The stop code was read, but the dump's driver list could not be read safely.".into();
        decide(&mut d, &builtin_windows);
        assert_eq!(d.driver, None);
        assert!(
            d.driver_note.ends_with("so no driver is named."),
            "{}",
            d.driver_note
        );
        // The caller's own idea of Windows files counts (a Microsoft file
        // found on this PC that is not in the built-in list).
        let mut d = dump(0xD1, Some("msextra.sys"), &["msextra.sys"]);
        decide(&mut d, &|n: &str| builtin_windows(n) || n == "msextra.sys");
        assert_eq!(d.driver, None);
    }
}
