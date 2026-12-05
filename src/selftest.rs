//! `--selftest`: runs synthetic events and a synthetic crash dump through the
//! whole pipeline and checks the results, then does a read-only check that
//! this PC's System log can be read (counts only; no event text is shown).
//! Writes nothing outside a temporary folder, which it removes.

use crate::analysis;
use crate::classify::classify;
use crate::kb;
use crate::model::{Classified, Kind, Severity};
use crate::report::{self, ReportOptions};
use crate::settings::Settings;

fn check(log: &mut Vec<String>, ok: bool, what: &str) -> Result<(), String> {
    if ok {
        log.push(format!("ok    {what}"));
        Ok(())
    } else {
        Err(format!("FAIL  {what}"))
    }
}

const SAMPLE_XML: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Application Error" /><EventID Qualifiers="0">1000</EventID><Level>2</Level><TimeCreated SystemTime="2026-11-20T09:15:02.1234567Z" /><EventRecordID>91234</EventRecordID><Channel>Application</Channel><Computer>SELFTEST-PC</Computer></System><EventData><Data Name="AppName">Tunebox.exe</Data><Data Name="AppVersion">4.2.1.0</Data><Data Name="AppTimeStamp">6712a0c3</Data><Data Name="ModuleName">auraverb64.dll</Data><Data Name="ModuleVersion">1.0.0.0</Data><Data Name="ModuleTimeStamp">6712a0c3</Data><Data Name="ExceptionCode">c0000005</Data><Data Name="FaultingOffset">000000000001a2f4</Data></EventData></Event>"#;

/// A synthetic 64-bit small memory dump header with stop code 0xD1.
pub fn synthetic_dump() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..4].copy_from_slice(b"PAGE");
    b[4..8].copy_from_slice(b"DU64");
    b[0x08..0x0C].copy_from_slice(&15u32.to_le_bytes());
    b[0x0C..0x10].copy_from_slice(&26100u32.to_le_bytes());
    b[0x38..0x3C].copy_from_slice(&0xD1u32.to_le_bytes());
    for (i, p) in [0x28u64, 2, 0, 0xfffff806_5a1c3e2f].iter().enumerate() {
        let o = 0x40 + i * 8;
        b[o..o + 8].copy_from_slice(&p.to_le_bytes());
    }
    b[0xF98..0xF9C].copy_from_slice(&4u32.to_le_bytes());
    // 2026-11-20 09:00:00 UTC as a FILETIME.
    let ft: u64 = (1_795_165_200u64 + 11_644_473_600) * 10_000_000;
    b[0xFA8..0xFB0].copy_from_slice(&ft.to_le_bytes());
    b
}

pub fn run() -> Result<Vec<String>, String> {
    let mut log = Vec::new();

    // 1. The knowledge base.
    let (e, b, u, x) = (
        kb::all_events().len(),
        kb::all_bugchecks().len(),
        kb::all_update_codes().len(),
        kb::all_exception_codes().len(),
    );
    log.push(format!(
        "      knowledge base: {e} events, {b} stop codes, {u} update codes, {x} crash codes"
    ));
    check(
        &mut log,
        e >= 120 && b >= 60,
        "knowledge base has its minimum size",
    )?;
    check(
        &mut log,
        kb::event("Microsoft-Windows-Kernel-Power", 41).is_some()
            && kb::bugcheck(0x1000_007E).is_some()
            && kb::update_error(0x800F_0922).is_some(),
        "knowledge base lookups",
    )?;

    // 2. Event XML -> raw event -> plain-language issue.
    let raw = crate::sources::evt::parse_event_xml(SAMPLE_XML)
        .ok_or("FAIL  synthetic event XML did not parse")?;
    check(
        &mut log,
        raw.event_id == 1000 && raw.get("AppName") == Some("Tunebox.exe") && raw.level == 2,
        "event XML parsing",
    )?;
    let issue = classify(&raw)
        .into_iter()
        .find_map(|c| match c {
            Classified::Issue(i) => Some(*i),
            _ => None,
        })
        .ok_or("FAIL  the app crash was not classified as an issue")?;
    check(
        &mut log,
        issue.kind == Kind::AppCrash
            && issue.subject == "Tunebox.exe"
            && issue.code.as_deref() == Some("0xC0000005")
            && !issue.steps.is_empty(),
        "app crash classified and explained",
    )?;

    // 3. A synthetic crash dump header.
    let dump = crate::crash::parse::read_bytes(&synthetic_dump())
        .ok_or("FAIL  synthetic crash dump header did not parse")?;
    check(
        &mut log,
        dump.bugcheck == 0xD1 && dump.params[3] == 0xfffff806_5a1c3e2f,
        "crash dump header: stop code and parameters",
    )?;
    let di = crate::classify::classify_dump(&dump);
    check(
        &mut log,
        di.kind == Kind::BlueScreen
            && di.code_name.as_deref() == kb::bugcheck(0xD1).map(|b| b.name),
        "crash dump explained",
    )?;

    // 3b. Deeper: synthetic small and kernel dumps with driver lists and
    // stacks, through the verdict.
    {
        use crate::crash::synth;
        use crate::model::Confidence;
        let small = crate::crash::parse::read_bytes(&synth::triage(
            0xD1,
            [0, 2, 0, 0xFFFF_F800_2000_0400],
            synth::DRIVERS,
            &[0xFFFF_F800_1000_0010],
        ))
        .ok_or("FAIL  synthetic small dump did not parse")?;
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
        let img = synth::image(&mods, &[0xFFFF_F801_0000_0100, 0xFFFF_F801_3000_0800]);
        let kernel = crate::crash::parse::read_bytes(&synth::bitmap_dump(&img, 0x133, [0; 4]))
            .ok_or("FAIL  synthetic kernel dump did not parse")?;
        check(
            &mut log,
            small.modules.len() == 4
                && kernel.modules.len() == 2
                && kernel.stack_modules.len() == 2,
            "crash dumps: driver lists and stacks read (small and kernel)",
        )?;
        let (dumps, _) = crate::crash::analyze(vec![small, kernel], false, crate::timeutil::now());
        check(
            &mut log,
            dumps[0].driver.as_deref() == Some("fakegpu.sys")
                && dumps[0].confidence == Some(Confidence::High)
                && dumps[1].driver.as_deref() == Some("fakeaudio.sys")
                && dumps[1].confidence == Some(Confidence::Medium),
            "crash dumps: likely driver and confidence",
        )?;
    }

    // 4. The demo history through grouping, scores and the boot history.
    let a = crate::demo::analysis(30);
    let tz = crate::demo::tz();
    check(&mut log, a.days.len() == 30, "30 daily stability scores")?;
    check(
        &mut log,
        a.days.iter().all(|d| (0.0..=10.0).contains(&d.score)),
        "scores between 0 and 10",
    )?;
    let tune = a.groups.iter().find(|g| g.subject == "Tunebox.exe");
    check(
        &mut log,
        tune.is_some_and(|g| g.count == 12),
        "repeated crashes grouped (12 of one app)",
    )?;
    check(
        &mut log,
        a.boots
            .iter()
            .any(|b| b.previous_end_kind == analysis::EndKind::BlueScreen)
            && a.boots
                .iter()
                .any(|b| b.previous_end_kind == analysis::EndKind::Unexpected),
        "startup history marks blue screens and unexpected shutdowns",
    )?;
    let cards = analysis::cards(&a, &tz, 30);
    check(
        &mut log,
        cards.iter().all(|c| c.count > 0),
        "every Home card has demo problems",
    )?;
    let h = analysis::headline(&a, &tz, 7);
    check(
        &mut log,
        h.tone == Some(Severity::Critical),
        "headline flags serious problems",
    )?;

    // 5. Reports, masked, written to a temporary folder.
    let dir = std::env::temp_dir().join(format!("eventforge-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("FAIL  temp folder: {e}"))?;
    let result = (|| -> Result<(), String> {
        let o = ReportOptions::default();
        let html = report::html(&a, &tz, &o);
        let text = report::text(&a, &tz, &o);
        std::fs::write(dir.join("report.html"), &html).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("report.txt"), &text).map_err(|e| e.to_string())?;
        check(
            &mut log,
            !html.contains("\\Users\\Alex\\") && html.contains("Users\\&lt;user&gt;"),
            "report masks personal folders",
        )?;
        check(
            &mut log,
            text.contains("What to do:") && html.len() > 5_000,
            "HTML and text reports written",
        )?;
        let s = Settings {
            days: 7,
            ..Default::default()
        };
        s.save(&dir).map_err(|e| e.to_string())?;
        check(
            &mut log,
            Settings::load(&dir) == s,
            "settings saved and loaded",
        )?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;

    // 6. This PC: can the System log be read? Counts only.
    let since = crate::timeutil::now() - 2 * 86_400;
    match crate::sources::evt::query_since("System", since, 2_000) {
        Ok(events) => log.push(format!(
            "ok    this PC's System log is readable ({} relevant events in the last 2 days; contents not shown)",
            events.len()
        )),
        Err(e) => log.push(format!("note  this PC's System log could not be read: {e}")),
    }
    Ok(log)
}
