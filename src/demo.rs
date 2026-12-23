//! Invented, plausible events for `--demo`, screenshots and the self-test.
//! Every name in here is made up: the apps, drivers, services, the computer
//! and the user. The events go through the real classification and analysis.

use crate::analysis::{self, Analysis};
use crate::crash::details::{DriverDetails, Signature};
use crate::crash::CrashReport;
use crate::model::{CrashDump, DumpModule, RawEvent, SourceStatus};
use crate::timeutil::Tz;

/// The demo's fixed "now": Tuesday 24 November 2026, 16:20 local time (UTC+1).
pub const NOW: i64 = 20_781 * 86_400 + 15 * 3600 + 20 * 60;

const DAY: i64 = 86_400;
const COMPUTER: &str = "DESKTOP-DEMO7";

pub fn tz() -> Tz {
    Tz::Fixed(3600)
}

/// Local midnight of the day `days_ago` before the demo's today, plus `hh:mm`.
fn at(days_ago: i64, hh: i64, mm: i64) -> i64 {
    let today_start = (NOW + 3600).div_euclid(DAY) * DAY - 3600;
    today_start - days_ago * DAY + hh * 3600 + mm * 60
}

/// When the PC was switched on, `days_ago`.
fn boot_at(days_ago: i64) -> i64 {
    at(days_ago, 8, 10 + (days_ago * 7) % 35)
}

struct Builder {
    events: Vec<RawEvent>,
    record: u64,
}

impl Builder {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        channel: &str,
        provider: &str,
        id: u32,
        level: u8,
        time: i64,
        data: &[(&str, &str)],
        message: &str,
    ) {
        self.record += 1;
        let data: Vec<(String, String)> = data
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        let xml = xml_for(channel, provider, id, level, time, self.record, &data);
        self.events.push(RawEvent {
            channel: channel.into(),
            provider: provider.into(),
            event_id: id,
            level,
            time,
            record_id: 40_000 + self.record,
            computer: COMPUTER.into(),
            user_sid: None,
            data,
            message: message.into(),
            xml,
        });
    }
}

fn iso(t: i64) -> String {
    let day = t.div_euclid(DAY) as i32;
    let s = t.rem_euclid(DAY);
    format!(
        "{}T{:02}:{:02}:{:02}.0000000Z",
        crate::timeutil::iso_date(day),
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The XML shape EvtRender produces, for the technical details view.
fn xml_for(
    channel: &str,
    provider: &str,
    id: u32,
    level: u8,
    time: i64,
    record: u64,
    data: &[(String, String)],
) -> String {
    let mut x = String::new();
    x.push_str(
        "<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\n  <System>\n",
    );
    x.push_str(&format!("    <Provider Name=\"{}\" />\n", esc(provider)));
    x.push_str(&format!(
        "    <EventID>{id}</EventID>\n    <Level>{level}</Level>\n"
    ));
    x.push_str(&format!(
        "    <TimeCreated SystemTime=\"{}\" />\n",
        iso(time)
    ));
    x.push_str(&format!(
        "    <EventRecordID>{}</EventRecordID>\n    <Channel>{}</Channel>\n    <Computer>{COMPUTER}</Computer>\n  </System>\n  <EventData>\n",
        40_000 + record,
        esc(channel)
    ));
    for (n, v) in data {
        if n.is_empty() {
            x.push_str(&format!("    <Data>{}</Data>\n", esc(v)));
        } else {
            x.push_str(&format!(
                "    <Data Name=\"{}\">{}</Data>\n",
                esc(n),
                esc(v)
            ));
        }
    }
    x.push_str("  </EventData>\n</Event>");
    x
}

const SYS: &str = "System";
const APP: &str = "Application";
const WU: &str = "Microsoft-Windows-WindowsUpdateClient";
const CU: &str =
    "2026-11 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5079914)";

fn app_error(b: &mut Builder, time: i64, app: &str, module: &str, code: &str) {
    b.push(
        APP,
        "Application Error",
        1000,
        2,
        time,
        &[
            ("AppName", app),
            ("AppVersion", "4.2.1.0"),
            ("AppTimeStamp", "6712a0c3"),
            ("ModuleName", module),
            ("ModuleVersion", "4.2.1.0"),
            ("ModuleTimeStamp", "6712a0c3"),
            ("ExceptionCode", code),
            ("FaultingOffset", "000000000001a2f4"),
            ("ProcessId", "0x2c48"),
        ],
        &format!("Faulting application name: {app}, version: 4.2.1.0\nFaulting module name: {module}\nException code: 0x{code}"),
    );
}

fn app_hang(b: &mut Builder, time: i64, app: &str) {
    b.push(
        APP,
        "Application Hang",
        1002,
        2,
        time,
        &[
            ("", app),
            ("", "3.0.5.0"),
            ("", "1a3c"),
            ("", "01db4f2e9c1a"),
            ("", "4294967295"),
        ],
        &format!(
            "The program {app} version 3.0.5.0 stopped interacting with Windows and was closed."
        ),
    );
}

/// Invented raw events (oldest first) and crash dumps.
pub fn raw() -> (Vec<RawEvent>, Vec<CrashDump>) {
    let mut b = Builder {
        events: Vec::new(),
        record: 0,
    };

    // A normal day: on in the morning, off at night. 92 days of history.
    for d in (0..92).rev() {
        let on = boot_at(d);
        let boot_ms = 21_000 + ((d * 3_217) % 19_000) as u32;
        let slow = d == 6 || d == 19;
        b.push(
            SYS,
            "Microsoft-Windows-Kernel-General",
            12,
            4,
            on,
            &[("StartTime", &iso(on))],
            "The operating system started.",
        );
        b.push(
            SYS,
            "EventLog",
            6005,
            4,
            on + 20,
            &[],
            "The Event log service was started.",
        );
        let ms = if slow {
            151_000 + d as u32 * 100
        } else {
            boot_ms
        };
        b.push(
            "Microsoft-Windows-Diagnostics-Performance/Operational",
            "Microsoft-Windows-Diagnostics-Performance",
            100,
            if slow { 2 } else { 4 },
            on + 240,
            &[
                ("BootTime", &ms.to_string()),
                ("MainPathBootTime", &(ms * 2 / 3).to_string()),
            ],
            "Windows has started up.",
        );
        if d == 6 {
            b.push(
                "Microsoft-Windows-Diagnostics-Performance/Operational",
                "Microsoft-Windows-Diagnostics-Performance",
                101,
                3,
                on + 241,
                &[("Name", "SyncPilot.exe"), ("FriendlyName", "SyncPilot"), ("TotalTime", "38000"), ("DegradationTime", "31000")],
                "This application took longer than usual to start up, resulting in a performance degradation in the system startup process.",
            );
        }
        if d == 0 {
            continue;
        }
        // Sleep over lunch on some days.
        if d % 3 == 0 {
            b.push(
                SYS,
                "Microsoft-Windows-Kernel-Power",
                42,
                4,
                at(d, 13, 0),
                &[],
                "The system is entering sleep.",
            );
            b.push(
                SYS,
                "Microsoft-Windows-Kernel-Power",
                107,
                4,
                at(d, 13, 40),
                &[],
                "The system has resumed from sleep.",
            );
        }
        // How the day ended. Days 2, 4, 9 and 18 end badly (below).
        if [3, 5, 10, 19].contains(&d) {
            continue;
        }
        let off = at(d, 22, 30 + d % 20);
        if d == 8 || d == 25 {
            b.push(
                SYS,
                "User32",
                1074,
                4,
                off - 30,
                &[
                    ("param1", "C:\\Windows\\servicing\\TrustedInstaller.exe (DESKTOP-DEMO7)"),
                    ("param2", COMPUTER),
                    ("param3", "Operating System: Upgrade (Planned)"),
                    ("param4", "0x80020003"),
                    ("param5", "restart"),
                    ("param6", ""),
                    ("param7", "NT AUTHORITY\\SYSTEM"),
                ],
                "The process TrustedInstaller.exe has initiated the restart of computer DESKTOP-DEMO7.",
            );
        } else {
            b.push(
                SYS,
                "User32",
                1074,
                4,
                off - 20,
                &[
                    ("param1", "C:\\Windows\\System32\\RuntimeBroker.exe (DESKTOP-DEMO7)"),
                    ("param2", COMPUTER),
                    ("param3", "Other (Unplanned)"),
                    ("param4", "0x0"),
                    ("param5", "power off"),
                    ("param6", ""),
                    ("param7", "DESKTOP-DEMO7\\Alex"),
                ],
                "The process RuntimeBroker.exe has initiated the power off of computer DESKTOP-DEMO7.",
            );
        }
        b.push(
            SYS,
            "EventLog",
            6006,
            4,
            off,
            &[],
            "The Event log service was stopped.",
        );
        b.push(
            SYS,
            "Microsoft-Windows-Kernel-General",
            13,
            4,
            off + 5,
            &[],
            "The operating system is shutting down.",
        );
        b.push(
            "Microsoft-Windows-Diagnostics-Performance/Operational",
            "Microsoft-Windows-Diagnostics-Performance",
            200,
            4,
            off + 6,
            &[("ShutdownTime", &(9_000 + (d * 911 % 8_000)).to_string())],
            "Windows has shutdown.",
        );
    }

    // Two blue screens: the restart after each is logged at the next start.
    let bsod = |b: &mut Builder, d: i64, code: &str, file: &str| {
        let t = boot_at(d - 1) + 60;
        b.push(
            SYS,
            "Microsoft-Windows-Kernel-Power",
            41,
            1,
            t,
            &[
                (
                    "BugcheckCode",
                    &u32::from_str_radix(
                        code.trim_start_matches("0x")
                            .split(' ')
                            .next()
                            .unwrap_or("0"),
                        16,
                    )
                    .unwrap_or(0)
                    .to_string(),
                ),
                ("BugcheckParameter1", "0x0"),
                ("SleepInProgress", "0"),
                ("PowerButtonTimestamp", "0"),
                ("LongPowerButtonPressDetected", "false"),
            ],
            "The system has rebooted without cleanly shutting down first.",
        );
        b.push(
            SYS,
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            2,
            t + 40,
            &[
                ("param1", code),
                ("param2", &format!("C:\\Windows\\Minidump\\{file}")),
                ("param3", "8c2b6a1e-4f0d-4d7e-9a51-2f6c1e9d0b47"),
            ],
            "The computer has rebooted from a bugcheck.",
        );
    };
    bsod(
        &mut b,
        10,
        "0x000000d1 (0x0000000000000028, 0x0000000000000002, 0x0000000000000000, 0xfffff8065a1c3e2f)",
        "111526-11234-01.dmp",
    );
    bsod(
        &mut b,
        3,
        "0x0000009f (0x0000000000000003, 0xffffc40f3a1e7060, 0xfffff8064c27f750, 0xffffc40f3b5c88a0)",
        "112226-10937-01.dmp",
    );

    // Unexpected shutdowns: power lost on day 5 -> logged at the next start;
    // the power button held on day 19.
    let t = boot_at(4) + 70;
    b.push(
        SYS,
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        t,
        &[
            ("BugcheckCode", "0"),
            ("SleepInProgress", "0"),
            ("LongPowerButtonPressDetected", "false"),
        ],
        "The system has rebooted without cleanly shutting down first.",
    );
    b.push(
        SYS,
        "EventLog",
        6008,
        2,
        t + 10,
        &[("", "21:47:12"), ("", "11/19/2026")],
        "The previous system shutdown was unexpected.",
    );
    let t = boot_at(18) + 70;
    b.push(
        SYS,
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        t,
        &[
            ("BugcheckCode", "0"),
            ("SleepInProgress", "0"),
            ("LongPowerButtonPressDetected", "true"),
        ],
        "The system has rebooted without cleanly shutting down first.",
    );

    // A music app that keeps crashing in an audio plug-in.
    for (d, h, m) in [
        (6, 19, 2),
        (6, 19, 9),
        (5, 20, 15),
        (4, 18, 41),
        (4, 18, 44),
        (3, 21, 5),
        (2, 17, 30),
        (2, 19, 12),
        (1, 12, 3),
        (1, 20, 48),
        (0, 9, 15),
        (0, 14, 2),
    ] {
        app_error(
            &mut b,
            at(d, h, m),
            "Tunebox.exe",
            "auraverb64.dll",
            "c0000005",
        );
    }
    // A photo app that freezes now and then.
    for (d, h, m) in [(9, 11, 20), (4, 15, 2), (1, 10, 44)] {
        app_hang(&mut b, at(d, h, m), "PhotoNest.exe");
    }
    // A drawing app with heap corruption, twice.
    for (d, h, m) in [(12, 16, 30), (7, 10, 5)] {
        app_error(
            &mut b,
            at(d, h, m),
            "SketchPadPro.exe",
            "ntdll.dll",
            "c0000374",
        );
    }
    // A Kurdish-named app crashed once (shows right-to-left names).
    app_error(
        &mut b,
        at(15, 13, 37),
        "ژمێریار.exe",
        "ژمێریار.exe",
        "c0000409",
    );
    // A .NET app.
    b.push(
        APP,
        ".NET Runtime",
        1026,
        2,
        at(8, 9, 50),
        &[("", "Application: BudgetBook.exe\nCoreCLR Version: 8.0.1125.51716\n.NET Version: 8.0.11\nDescription: The process was terminated due to an unhandled exception.\nException Info: System.IO.FileNotFoundException: Could not find file 'settings.json'.\n   at BudgetBook.App.Load()")],
        "Application: BudgetBook.exe\nDescription: The process was terminated due to an unhandled exception.",
    );

    // The November cumulative update failed twice, then installed.
    for (d, h) in [(3, 3), (1, 3)] {
        b.push(SYS, WU, 20, 2, at(d, h, 12), &[("errorCode", "0x800f0922"), ("updateTitle", CU), ("updateGuid", "{3c1f8e2a-6b7d-4a90-8e5c-0d2b9f4a71e3}"), ("updateRevisionNumber", "1")], &format!("Installation Failure: Windows failed to install the following update with error 0x800F0922: {CU}."));
    }
    b.push(
        SYS,
        WU,
        19,
        4,
        at(0, 9, 2),
        &[
            ("updateTitle", CU),
            ("updateGuid", "{3c1f8e2a-6b7d-4a90-8e5c-0d2b9f4a71e3}"),
        ],
        &format!(
            "Installation Successful: Windows successfully installed the following update: {CU}"
        ),
    );
    b.push(SYS, WU, 19, 4, at(5, 4, 30), &[("updateTitle", "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.118.0)")], "Installation Successful.");
    // A program installed the day before the second blue screen.
    b.push(
        APP,
        "MsiInstaller",
        1033,
        4,
        at(4, 19, 20),
        &[
            ("", "CamLink Studio"),
            ("", "4.1.0"),
            ("", "1033"),
            ("", "0"),
            ("", "Wavelink Inc."),
        ],
        "Windows Installer installed the product.",
    );
    // A driver update that would not download.
    b.push(
        SYS,
        WU,
        31,
        2,
        at(13, 11, 0),
        &[
            ("errorCode", "0x80072efd"),
            ("updateTitle", "Wavelink Inc. - Net - 5.12.3.4"),
        ],
        "Windows Update failed to download an update.",
    );

    // The second disk is getting tired.
    for (d, h) in [(14, 10), (9, 16), (6, 12), (2, 18), (1, 9)] {
        b.push(SYS, "disk", 153, 3, at(d, h, 33), &[("", "\\Device\\Harddisk1\\DR1"), ("", "0x2c3f1a00"), ("", "1")], "The IO operation at logical block address 0x2c3f1a00 for Disk 1 (PDO name: \\Device\\0000004a) was retried.");
    }
    b.push(
        SYS,
        "disk",
        7,
        2,
        at(12, 21, 4),
        &[("", "\\Device\\Harddisk1\\DR1")],
        "The device, \\Device\\Harddisk1\\DR1, has a bad block.",
    );

    // Corrected hardware errors on a PCI Express link.
    for d in [21, 16, 11, 11, 7, 5, 2, 0] {
        b.push(
            SYS,
            "Microsoft-Windows-WHEA-Logger",
            17,
            3,
            at(d, 14, 20 + d),
            &[
                ("ErrorSource", "4"),
                ("ErrorType", "PCI Express"),
                ("DeviceName", "PCI Express Root Port"),
                ("PrimaryBusName", "0"),
                ("FunctionNumber", "1"),
            ],
            "A corrected hardware error has occurred.",
        );
    }

    // Twice the processor corrected an internal error.
    for d in [9, 3] {
        b.push(
            SYS,
            "Microsoft-Windows-WHEA-Logger",
            19,
            3,
            at(d, 22, 41),
            &[
                ("ErrorSource", "1"),
                ("ErrorType", "Cache Hierarchy Error"),
                ("ApicId", "6"),
            ],
            "A corrected hardware error has occurred. Component: Processor Core.",
        );
    }

    // Drivers: the display driver recovered three times; a driver did not load.
    for (d, h) in [(11, 20), (6, 21), (2, 22)] {
        b.push(
            SYS,
            "Display",
            4101,
            3,
            at(d, h, 8),
            &[("", "glimmerkm"), ("", "")],
            "Display driver glimmerkm stopped responding and has successfully recovered.",
        );
    }
    b.push(
        SYS,
        "Microsoft-Windows-Kernel-PnP",
        219,
        3,
        at(4, 8, 15),
        &[
            ("DriverName", "USB\\VID_1A2B&PID_7C01\\5&2c1f&0&3"),
            ("Status", "0xc0000365"),
            ("FailureName", "\\Driver\\WUDFRd"),
        ],
        "The driver \\Driver\\WUDFRd failed to load for the device USB\\VID_1A2B&PID_7C01.",
    );

    // Background services.
    for d in [8, 3] {
        b.push(
            SYS,
            "Service Control Manager",
            7031,
            2,
            at(d, 15, 40),
            &[
                ("param1", "Print Spooler"),
                ("param2", "1"),
                ("param3", "60000"),
                ("param4", "1"),
                ("param5", "Restart the service"),
            ],
            "The Print Spooler service terminated unexpectedly. It has done this 1 time(s).",
        );
    }
    b.push(SYS, "Service Control Manager", 7000, 2, at(6, 8, 13), &[("param1", "SyncPilot Helper"), ("param2", "%%2")], "The SyncPilot Helper service failed to start due to the following error: The system cannot find the file specified.");

    // Everyday noise that is harmless.
    for d in [20, 14, 9, 5, 1, 0] {
        b.push(SYS, "Microsoft-Windows-DistributedCOM", 10016, 3, at(d, 8, 16), &[("param1", "application-specific"), ("param2", "Local"), ("param3", "Activation")], "The application-specific permission settings do not grant Local Activation permission.");
    }
    b.push(SYS, "Microsoft-Windows-DNS-Client", 1014, 3, at(2, 13, 2), &[("QueryName", "updates.example.net")], "Name resolution for the name timed out after none of the configured DNS servers responded.");

    // Microsoft Defender found and removed something.
    b.push(
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        1116,
        3,
        at(16, 17, 45),
        &[
            ("Threat Name", "PUA:Win32/Bundlore"),
            ("Severity Name", "Low"),
            (
                "Path",
                "file:_C:\\Users\\Alex\\Downloads\\free-converter-setup.exe",
            ),
            ("Action Name", "Quarantine"),
        ],
        "Microsoft Defender Antivirus has detected malware or other potentially unwanted software.",
    );
    b.push(
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        1117,
        4,
        at(16, 17, 46),
        &[("Threat Name", "PUA:Win32/Bundlore"), ("Action Name", "Quarantine")],
        "Microsoft Defender Antivirus has taken action to protect this machine from malware or other potentially unwanted software.",
    );

    // Three failed sign-ins (shown only as counts).
    for (d, h) in [(6, 7), (6, 7), (2, 23)] {
        b.push(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4625,
            0,
            at(d, h, 58),
            &[],
            "",
        );
    }

    b.events.sort_by_key(|e| e.time);
    let mods = demo_modules();
    let stack = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let dumps = vec![
        CrashDump {
            file: "111526-11234-01.dmp".into(),
            size: 2_413_568,
            file_time: at(9, 8, 13),
            crash_time: Some(at(10, 23, 51)),
            bugcheck: 0xD1,
            params: [0x28, 2, 0, 0xfffff8065a1c3e2f],
            dump_type: "Small memory dump".into(),
            build: Some(26200),
            uptime_secs: Some(5 * 3600 + 12 * 60),
            processors: Some(12),
            modules: mods.clone(),
            fault_module: Some("netwave64.sys".into()),
            stack_modules: stack(&[
                "ntoskrnl.exe",
                "netwave64.sys",
                "ndis.sys",
                "netwave64.sys",
                "tcpip.sys",
            ]),
            depth: "Read 6 loaded drivers and 2,048 values from the crashing task's stack.".into(),
            ..Default::default()
        },
        CrashDump {
            file: "112226-10937-01.dmp".into(),
            size: 1_982_464,
            file_time: at(2, 8, 13),
            crash_time: Some(at(3, 22, 58)),
            bugcheck: 0x9F,
            params: [
                3,
                0xffffc40f3a1e7060,
                0xfffff8064c27f750,
                0xffffc40f3b5c88a0,
            ],
            dump_type: "Small memory dump".into(),
            build: Some(26200),
            uptime_secs: Some(26 * 3600 + 40 * 60),
            processors: Some(12),
            modules: mods.clone(),
            stack_modules: stack(&[
                "ntoskrnl.exe",
                "camlink64.sys",
                "ntoskrnl.exe",
                "camlink64.sys",
                "hal.dll",
            ]),
            depth: "Read 6 loaded drivers and 2,048 values from the crashing task's stack.".into(),
            ..Default::default()
        },
        // Older than the period: only on the crash analysis page.
        CrashDump {
            file: "100326-9812-01.dmp".into(),
            size: 2_201_600,
            file_time: at(52, 9, 2),
            crash_time: Some(at(52, 8, 57)),
            bugcheck: 0xD1,
            params: [0x10, 2, 1, 0xfffff8065a1c41b0],
            dump_type: "Small memory dump".into(),
            build: Some(26200),
            uptime_secs: Some(2 * 3600 + 5 * 60),
            processors: Some(12),
            modules: mods.clone(),
            fault_module: Some("netwave64.sys".into()),
            stack_modules: stack(&["netwave64.sys", "ndis.sys", "ntoskrnl.exe"]),
            depth: "Read 6 loaded drivers and 2,048 values from the crashing task's stack.".into(),
            ..Default::default()
        },
        // Windows recovered without a blue screen.
        CrashDump {
            file: "WATCHDOG-20261119-1412.dmp".into(),
            size: 412_106_752,
            file_time: at(5, 14, 12),
            crash_time: Some(at(5, 14, 12)),
            bugcheck: 0x141,
            params: [0xffffc40f40a2b010, 0xfffff806721d33a0, 0, 0],
            dump_type: "Live kernel memory dump".into(),
            build: Some(26200),
            live: true,
            modules: mods,
            fault_module: None,
            stack_modules: stack(&[
                "dxgkrnl.sys",
                "pixelcore64.sys",
                "pixelcore64.sys",
                "dxgkrnl.sys",
            ]),
            depth: "Read 6 loaded drivers and 3,072 values from the crashing task's stack.".into(),
            ..Default::default()
        },
    ];
    (b.events, dumps)
}

/// The invented drivers loaded in the demo dumps.
fn demo_modules() -> Vec<DumpModule> {
    [
        (
            "ntoskrnl.exe",
            0xffff_f806_4c00_0000u64,
            0x0104_5000u32,
            0x9c3f_1a20u32,
        ),
        ("hal.dll", 0xffff_f806_4b80_0000, 0x0006_8000, 0x5b1e_77d0),
        ("ndis.sys", 0xffff_f806_5800_0000, 0x0016_0000, 0x0b9d_33aa),
        (
            "netwave64.sys",
            0xffff_f806_5a1b_0000,
            0x0004_8000,
            0x5e8a_0c10,
        ),
        (
            "camlink64.sys",
            0xffff_f806_5b20_0000,
            0x0003_2000,
            0x6492_5b00,
        ),
        (
            "pixelcore64.sys",
            0xffff_f806_7200_0000,
            0x0280_0000,
            0x6a10_2200,
        ),
    ]
    .iter()
    .map(|(n, b, s, t)| DumpModule {
        name: n.to_string(),
        base: *b,
        size: *s,
        timestamp: *t,
    })
    .collect()
}

/// The demo's crash analysis: verdicts made by the real code, driver
/// details and settings invented (nothing is read from this PC).
pub fn crash_report(dumps: Vec<CrashDump>) -> CrashReport {
    let (dumps, _) = crate::crash::analyze(dumps, false, NOW);
    let details = vec![
        DriverDetails {
            name: "netwave64.sys".into(),
            path: Some(r"C:\Windows\System32\drivers\netwave64.sys".into()),
            description: "Netwave Wireless Adapter Driver".into(),
            company: "Netwave Labs".into(),
            product: "Netwave Wireless".into(),
            version: "3.1.42.0".into(),
            file_date: Some(at(2100, 10, 0)),
            signature: Signature::Signed,
            link_date: Some(0x5e8a_0c10),
        },
        DriverDetails {
            name: "camlink64.sys".into(),
            path: Some(r"C:\Windows\System32\DriverStore\FileRepository\camlink.inf_amd64_5c1f\camlink64.sys".into()),
            description: "CamLink USB Camera".into(),
            company: "Brightlens".into(),
            product: "CamLink".into(),
            version: "2.8.0.117".into(),
            file_date: Some(at(900, 10, 0)),
            signature: Signature::Catalog,
            link_date: Some(0x6492_5b00),
        },
        DriverDetails {
            name: "pixelcore64.sys".into(),
            path: Some(r"C:\Windows\System32\DriverStore\FileRepository\pixelcore.inf_amd64_09ab\pixelcore64.sys".into()),
            description: "PixelCore Graphics Driver".into(),
            company: "PixelCore Graphics".into(),
            product: "PixelCore Display".into(),
            version: "31.0.15.4601".into(),
            file_date: Some(at(60, 10, 0)),
            signature: Signature::Signed,
            link_date: Some(0x6a10_2200),
        },
    ];
    let conclusion = crate::crash::conclusion::conclude(&dumps, &details, NOW);
    let settings = crate::crash::dumpcfg::evaluate(&crate::crash::dumpcfg::DumpConfig {
        dump_kind: Some(7),
        always_keep: Some(0),
        auto_reboot: Some(1),
        paging_files: Some(vec![r"?:\pagefile.sys".into()]),
        system_drive: "C:".into(),
        ram: 16 * 1024 * 1024 * 1024,
        system_free: Some(18 * 1024 * 1024 * 1024),
        dedicated_file: false,
    });
    CrashReport {
        dumps,
        details,
        settings,
        system: vec![
            (
                "Windows".into(),
                "Windows 11 Pro 25H2 (build 26200.7171)".into(),
            ),
            ("PC".into(), "Example Computers Studio 7".into()),
            ("Motherboard".into(), "Example Computers EC-B760".into()),
            ("Firmware (BIOS/UEFI)".into(), "1.14.0 06/12/2026".into()),
            (
                "Processor".into(),
                "Example Core 7 3.4 GHz (12 logical processors)".into(),
            ),
            ("Memory".into(), "16 GB".into()),
        ],
        conclusion,
        folder: None,
        problem: None,
        needs_admin: false,
        made: NOW,
    }
}

/// What reading the invented sources gave.
fn sources(events: &[RawEvent], dumps: &[CrashDump]) -> Vec<SourceStatus> {
    let mut out: Vec<SourceStatus> = Vec::new();
    for e in events {
        match out.iter_mut().find(|s| s.name == e.channel) {
            Some(s) => s.read += 1,
            None => out.push(SourceStatus {
                name: e.channel.clone(),
                read: 1,
                ..Default::default()
            }),
        }
    }
    out.push(SourceStatus {
        name: "Microsoft-Windows-Kernel-PnP/Configuration".into(),
        read: 0,
        ..Default::default()
    });
    out.push(SourceStatus {
        name: "Crash dumps".into(),
        read: dumps.len(),
        ..Default::default()
    });
    out.push(SourceStatus {
        name: "Reliability records".into(),
        read: 0,
        problem: Some("Turned off on this PC".into()),
        needs_admin: false,
    });
    out
}

/// Windows' own stability index, invented: hourly samples that dip after
/// each crash.
fn windows_index() -> Vec<(i64, f64)> {
    (0..30)
        .rev()
        .map(|d| {
            let dip = match d {
                3 | 2 => 3.1,
                10 | 9 => 4.2,
                4 => 5.0,
                0 | 1 => 5.6,
                _ => 0.0,
            };
            let base = 8.0 + (d % 5) as f64 * 0.3;
            (at(d, 23, 0), (base - dip).clamp(1.0, 10.0))
        })
        .collect()
}

/// The demo analysis, built through the real pipeline.
pub fn analysis(days: u32) -> Analysis {
    let (events, dumps) = raw();
    let crash = crash_report(dumps);
    let classified = crate::scan::classify_all(&events, &crash.dumps);
    let mut a = analysis::build(
        classified,
        NOW,
        days,
        &tz(),
        sources(&events, &crash.dumps),
        windows_index(),
        true,
    );
    a.crash = crash;
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Kind;

    #[test]
    fn demo_covers_every_card() {
        let a = analysis(30);
        for card in Kind::CARDS {
            assert!(
                a.issues.iter().any(|i| card.kinds().contains(&i.kind)),
                "no demo issue for {card:?}"
            );
        }
        assert!(a.boots.len() >= 25, "{} boots", a.boots.len());
        assert_eq!(a.apps[0].name, "Tunebox.exe");
        assert_eq!(a.apps[0].crashes, 12);
        assert_eq!(
            a.signin_failures
                .as_ref()
                .map(|v| v.iter().map(|d| d.1).sum::<u32>()),
            Some(3)
        );
        assert_eq!(a.days.len(), 30);
        assert!(a.days.iter().any(|d| d.score < 5.0));
        use crate::analysis::EndKind;
        let ends: Vec<EndKind> = a.boots.iter().map(|b| b.previous_end_kind).collect();
        assert_eq!(
            ends.iter().filter(|e| **e == EndKind::BlueScreen).count(),
            2,
            "{ends:?}"
        );
        assert_eq!(
            ends.iter().filter(|e| **e == EndKind::Unexpected).count(),
            2,
            "{ends:?}"
        );
        for c in crate::analysis::cards(&a, &tz(), 30) {
            assert!(c.count > 0, "{:?} has no counted problems", c.card);
        }
    }

    #[test]
    fn demo_time_is_a_tuesday_afternoon() {
        let tz = tz();
        let l = tz.local(NOW);
        assert_eq!(
            (l.year, l.month, l.dom, l.hour, l.minute),
            (2026, 11, 24, 16, 20)
        );
        assert_eq!(l.weekday, 1);
    }
}
