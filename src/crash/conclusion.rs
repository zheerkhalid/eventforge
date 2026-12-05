//! The conclusion over all crash dumps: is one driver behind most of them,
//! does it look like hardware, or does every crash look different?

use super::details::DriverDetails;
use crate::kb::drivers;
use crate::model::{Confidence, CrashDump, Severity};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Conclusion {
    /// None when there is nothing to conclude (no dumps).
    pub tone: Option<Severity>,
    pub headline: String,
    pub lines: Vec<String>,
    /// Drivers named as the likely cause, with how many crashes each; most
    /// first.
    pub by_driver: Vec<(String, usize)>,
    /// Blue screens (not live reports) looked at.
    pub crashes: usize,
}

/// Counts names, most first (then by name).
fn tally<'a>(names: impl Iterator<Item = &'a str>) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = Vec::new();
    for n in names {
        match v.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(n)) {
            Some((_, c)) => *c += 1,
            None => v.push((n.to_string(), 1)),
        }
    }
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

fn crashes_word(n: usize) -> String {
    if n == 1 {
        "1 crash".into()
    } else {
        format!("{n} crashes")
    }
}

pub fn conclude(dumps: &[CrashDump], details: &[DriverDetails], now: i64) -> Conclusion {
    let blue: Vec<&CrashDump> = dumps.iter().filter(|d| !d.live).collect();
    let live: Vec<&CrashDump> = dumps.iter().filter(|d| d.live).collect();
    let n = blue.len();
    let mut c = Conclusion {
        crashes: n,
        by_driver: tally(blue.iter().filter_map(|d| d.driver.as_deref())),
        ..Default::default()
    };
    let detail = |name: &str| details.iter().find(|d| d.name.eq_ignore_ascii_case(name));

    if n == 0 && live.is_empty() {
        return c;
    }
    if n > 0 {
        let hardware = blue.iter().filter(|d| d.hardware).count();
        let codes = {
            let mut v: Vec<u32> = blue.iter().map(|d| d.bugcheck & 0x0FFF_FFFF).collect();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        let top = c.by_driver.first().cloned();
        // Two drivers named equally often: neither is "the" cause.
        let tied = c
            .by_driver
            .get(1)
            .is_some_and(|second| top.as_ref().is_some_and(|t| t.1 == second.1));
        c.tone = Some(Severity::Critical);
        match top {
            Some((_, k)) if tied && k * 2 >= n.div_ceil(2) => {
                let named: Vec<String> = c
                    .by_driver
                    .iter()
                    .take(4)
                    .map(|(name, k)| format!("{} ({})", drivers::describe(name), crashes_word(*k)))
                    .collect();
                c.headline = "The crashes point at different drivers".into();
                c.lines
                    .push(format!("Named as the likely cause: {}.", named.join(", ")));
                c.lines.push("Update or reinstall each of them (see the drivers below). If blue screens go on with several drivers named, test the memory: damaged memory can make different drivers crash.".into());
            }
            Some((name, k)) if k * 2 >= n || (n <= 2 && k >= 1) => {
                let sure = blue
                    .iter()
                    .filter(|d| {
                        d.driver
                            .as_deref()
                            .is_some_and(|x| x.eq_ignore_ascii_case(&name))
                    })
                    .filter_map(|d| d.confidence)
                    .max()
                    .unwrap_or(Confidence::Low);
                c.headline = if n == 1 {
                    format!("The crash points at {}", drivers::describe(&name))
                } else {
                    format!(
                        "{k} of {} point at {}",
                        crashes_word(n),
                        drivers::describe(&name)
                    )
                };
                c.lines.push(format!(
                    "{} {}",
                    sure.label(),
                    match sure {
                        Confidence::High => "the cause: the crash happened inside its own code.",
                        Confidence::Medium => "the cause: it was busy in the task that crashed.",
                        Confidence::Low => "involved.",
                    }
                ));
                let d = detail(&name);
                let update = drivers::known(&name).map(|k| k.update.to_string()).unwrap_or_else(|| {
                    match d.filter(|d| !d.company.is_empty() || !d.product.is_empty()) {
                        Some(d) => format!(
                            "Update or reinstall {} (from {}), or uninstall it to test.",
                            if d.product.is_empty() { &d.name } else { &d.product },
                            if d.company.is_empty() { "its maker" } else { &d.company }
                        ),
                        None => format!(
                            "Find out what {name} belongs to (search its name), then update, reinstall or uninstall that program or device driver."
                        ),
                    }
                });
                c.lines.push(update);
                if let Some(d) = d {
                    if let Some(age) = d.age_years(now).filter(|a| *a >= 4) {
                        c.lines.push(format!(
                            "This driver is about {age} years old. A newer version very likely exists."
                        ));
                    }
                    if matches!(
                        d.signature,
                        super::details::Signature::NotSigned | super::details::Signature::Untrusted
                    ) {
                        c.lines.push("Its file is not validly signed, which is unusual for a driver: make sure it comes from a program you trust.".into());
                    }
                }
                if k < n {
                    let others = n - k;
                    c.lines.push(format!(
                        "The other {} {} not point at it; if crashes go on after updating, look at those too.",
                        crashes_word(others),
                        if others == 1 { "does" } else { "do" }
                    ));
                }
            }
            _ if hardware * 2 >= n => {
                c.headline = "The crashes point at hardware rather than a driver".into();
                c.lines.push("The stop codes are ones that hardware problems cause or report: memory, the processor, the disk, overheating or power.".into());
                c.lines.push("Run Windows Memory Diagnostic, check that the PC is not overheating, and undo any overclocking. Update the firmware (BIOS/UEFI) from the PC or motherboard maker.".into());
            }
            _ if codes >= 3 && n >= 3 => {
                c.headline = "Each crash looks different".into();
                c.lines.push("When the stop code keeps changing, the cause is usually not one driver but faulty memory, overheating, an unstable power supply or an overclock.".into());
                c.lines.push("Test the memory first (Windows Memory Diagnostic), then check temperatures and undo any overclocking.".into());
            }
            _ => {
                c.headline = if n == 1 {
                    "The crash does not point at one driver".into()
                } else {
                    "The crashes do not point at one driver".into()
                };
                c.lines.push("Install all Windows updates and the newest drivers from your PC or part maker. If blue screens repeat, test the memory.".into());
            }
        }
        let possible = tally(
            blue.iter()
                .filter(|d| d.driver.is_none())
                .flat_map(|d| d.suspects.iter().map(String::as_str)),
        );
        let possible: Vec<String> = possible
            .into_iter()
            .filter(|(name, _)| {
                !c.by_driver
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(name))
            })
            .take(4)
            .map(|(name, k)| format!("{} ({})", drivers::describe(&name), crashes_word(k)))
            .collect();
        if !possible.is_empty() {
            c.lines.push(format!(
                "Also active during crashes: {}.",
                possible.join(", ")
            ));
        }
    } else {
        c.tone = Some(Severity::Warning);
        c.headline = "No blue screens, but Windows recovered from driver problems".into();
    }
    if !live.is_empty() {
        let named = tally(live.iter().filter_map(|d| d.driver.as_deref()));
        let mut line = format!(
            "Windows also recovered {} without a blue screen (a driver stopped responding and was restarted)",
            if live.len() == 1 { "once".to_string() } else { format!("{} times", live.len()) }
        );
        if let Some((name, _)) = named.first() {
            line.push_str(&format!(", mostly {}", drivers::describe(name)));
        }
        line.push('.');
        c.lines.push(line);
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(code: u32, driver: Option<&str>, conf: Option<Confidence>) -> CrashDump {
        CrashDump {
            bugcheck: code,
            driver: driver.map(str::to_string),
            confidence: conf,
            ..Default::default()
        }
    }

    #[test]
    fn nothing_to_conclude() {
        let c = conclude(&[], &[], 0);
        assert_eq!(c.tone, None);
        assert!(c.headline.is_empty());
    }

    #[test]
    fn one_driver_behind_most_crashes() {
        let dumps = [
            d(0xD1, Some("fakegpu.sys"), Some(Confidence::High)),
            d(0x7E, Some("fakegpu.sys"), Some(Confidence::Medium)),
            d(0x133, None, None),
        ];
        let det = [DriverDetails {
            name: "fakegpu.sys".into(),
            company: "Example Devices".into(),
            product: "Example Graphics".into(),
            link_date: Some(1_600_000_000),
            ..Default::default()
        }];
        let c = conclude(&dumps, &det, 1_800_000_000);
        assert_eq!(c.headline, "2 of 3 crashes point at fakegpu.sys");
        assert_eq!(c.by_driver, [("fakegpu.sys".to_string(), 2)]);
        assert!(c.lines[0].starts_with("Very likely"));
        assert!(c.lines[1].contains("Example Graphics (from Example Devices)"));
        assert!(c.lines.iter().any(|l| l.contains("6 years old")));
        assert!(c.lines.iter().any(|l| l.contains("other 1 crash does not")));
    }

    #[test]
    fn a_tie_names_no_single_driver() {
        // Before: "1 of 2 crashes point at a.sys", picked by name order.
        let dumps = [
            d(0xD1, Some("b.sys"), Some(Confidence::High)),
            d(0x7E, Some("a.sys"), Some(Confidence::High)),
        ];
        let c = conclude(&dumps, &[], 0);
        assert_eq!(c.headline, "The crashes point at different drivers");
        assert!(
            c.lines[0].contains("a.sys (1 crash), b.sys (1 crash)"),
            "{:?}",
            c.lines
        );
        let dumps = [
            d(0xD1, Some("b.sys"), Some(Confidence::High)),
            d(0xD1, Some("b.sys"), Some(Confidence::High)),
            d(0x7E, Some("a.sys"), Some(Confidence::Medium)),
            d(0x7E, Some("a.sys"), Some(Confidence::Medium)),
        ];
        assert_eq!(
            conclude(&dumps, &[], 0).headline,
            "The crashes point at different drivers"
        );
        // A clear leader is still named, whatever the letter case.
        let dumps = [
            d(0xD1, Some("FakeGpu.sys"), Some(Confidence::Medium)),
            d(0xD1, Some("fakegpu.sys"), Some(Confidence::High)),
            d(0x7E, Some("a.sys"), Some(Confidence::Medium)),
        ];
        let c = conclude(&dumps, &[], 0);
        assert_eq!(c.headline, "2 of 3 crashes point at FakeGpu.sys");
        assert!(c.lines[0].starts_with("Very likely"));
    }

    #[test]
    fn known_drivers_are_described() {
        let c = conclude(
            &[d(0x116, Some("nvlddmkm.sys"), Some(Confidence::High))],
            &[],
            0,
        );
        assert!(
            c.headline.contains("NVIDIA graphics driver"),
            "{}",
            c.headline
        );
        assert!(c.lines[1].contains("NVIDIA"));
    }

    #[test]
    fn hardware_and_scattered_crashes() {
        let mut hw = d(0x124, None, None);
        hw.hardware = true;
        let c = conclude(&[hw.clone(), hw, d(0x50, None, None)], &[], 0);
        assert!(c.headline.contains("hardware"));
        let c = conclude(
            &[
                d(0x50, None, None),
                d(0x1E, None, None),
                d(0x3B, None, None),
            ],
            &[],
            0,
        );
        assert_eq!(c.headline, "Each crash looks different");
        let mut s = d(0x50, None, None);
        s.suspects = vec!["fakeusb.sys".into()];
        let c = conclude(&[s], &[], 0);
        assert_eq!(c.headline, "The crash does not point at one driver");
        assert!(c.lines.last().unwrap().contains("fakeusb.sys (1 crash)"));
    }

    #[test]
    fn live_reports_are_mentioned_separately() {
        let mut l = d(0x141, Some("fakegpu.sys"), Some(Confidence::High));
        l.live = true;
        let c = conclude(&[l.clone()], &[], 0);
        assert_eq!(c.crashes, 0);
        assert_eq!(c.tone, Some(Severity::Warning));
        assert!(c.lines[0].contains("recovered once"));
        let c = conclude(
            &[d(0xD1, Some("x.sys"), Some(Confidence::High)), l.clone(), l],
            &[],
            0,
        );
        let last = c.lines.last().unwrap();
        assert!(
            last.contains("recovered 2 times") && last.contains("mostly fakegpu.sys"),
            "{last}"
        );
    }
}
