//! A few facts about the PC that help whoever looks at a crash report: the
//! make and model, processor, memory and Windows version. No names, serial
//! numbers or addresses are read.

/// (label, value) pairs, in display order. Empty values are left out.
pub fn read() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let get = |key: &winreg::RegKey, name: &str| -> String {
            key.get_value::<String, _>(name)
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        if let Ok(k) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
            let build = get(&k, "CurrentBuild");
            let mut product = get(&k, "ProductName");
            // Windows 11 still says "Windows 10" here.
            if build.parse::<u32>().is_ok_and(|b| b >= 22000) {
                product = product.replace("Windows 10", "Windows 11");
            }
            let display = get(&k, "DisplayVersion");
            let ubr = k.get_value::<u32, _>("UBR").ok();
            let mut v = product;
            if !display.is_empty() {
                v.push_str(&format!(" {display}"));
            }
            if !build.is_empty() {
                v.push_str(&format!(
                    " (build {build}{})",
                    ubr.map(|u| format!(".{u}")).unwrap_or_default()
                ));
            }
            out.push(("Windows".into(), v));
        }
        if let Ok(k) = hklm.open_subkey(r"HARDWARE\DESCRIPTION\System\BIOS") {
            let maker = get(&k, "SystemManufacturer");
            let model = get(&k, "SystemProductName");
            let pc = format!("{maker} {model}").trim().to_string();
            out.push(("PC".into(), pc));
            let board = format!(
                "{} {}",
                get(&k, "BaseBoardManufacturer"),
                get(&k, "BaseBoardProduct")
            )
            .trim()
            .to_string();
            out.push(("Motherboard".into(), board));
            let bios = format!("{} {}", get(&k, "BIOSVersion"), get(&k, "BIOSReleaseDate"))
                .trim()
                .to_string();
            out.push(("Firmware (BIOS/UEFI)".into(), bios));
        }
        if let Ok(k) = hklm.open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") {
            let cpu = get(&k, "ProcessorNameString");
            let threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0);
            let v = if threads > 0 {
                format!("{cpu} ({threads} logical processors)")
            } else {
                cpu
            };
            out.push(("Processor".into(), v));
        }
        let ram = ram_bytes();
        if ram > 0 {
            out.push((
                "Memory".into(),
                format!("{:.0} GB", ram as f64 / (1024.0 * 1024.0 * 1024.0)),
            ));
        }
    }
    out.retain(|(_, v)| !v.trim().is_empty() && !is_placeholder(v));
    out
}

/// Firmware fill-ins that say nothing.
fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    [
        "to be filled by o.e.m.",
        "system product name",
        "default string",
        "not applicable",
    ]
    .iter()
    .any(|p| l.contains(p))
}

/// Installed memory in bytes (0 if unknown).
pub fn ram_bytes() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut m = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // SAFETY: a local structure with its size set.
        if unsafe { GlobalMemoryStatusEx(&mut m) }.is_ok() {
            return m.ullTotalPhys;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    #[test]
    fn placeholders_are_dropped() {
        assert!(super::is_placeholder(
            "System manufacturer System Product Name"
        ));
        assert!(!super::is_placeholder("Example Computers Model 7"));
    }
}
