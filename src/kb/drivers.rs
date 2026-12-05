//! Drivers worth knowing by name: which ones are part of Windows itself, and
//! what common add-on drivers belong to, so a crash verdict can say "the
//! graphics driver" instead of only a file name. Written for EventForge.

/// What kind of thing a driver belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverKind {
    Graphics,
    Network,
    Wireless,
    Storage,
    Audio,
    Bluetooth,
    Security,
    AntiCheat,
    Virtualization,
    HardwareTool,
    DiscTool,
    Usb,
    Other,
}

impl DriverKind {
    pub fn label(self) -> &'static str {
        match self {
            DriverKind::Graphics => "graphics",
            DriverKind::Network => "network (cable)",
            DriverKind::Wireless => "Wi-Fi",
            DriverKind::Storage => "disk controller",
            DriverKind::Audio => "sound",
            DriverKind::Bluetooth => "Bluetooth",
            DriverKind::Security => "security software",
            DriverKind::AntiCheat => "game anti-cheat",
            DriverKind::Virtualization => "virtual machines",
            DriverKind::HardwareTool => "hardware monitoring or tuning tool",
            DriverKind::DiscTool => "virtual drive tool",
            DriverKind::Usb => "USB device",
            DriverKind::Other => "add-on",
        }
    }
}

/// A driver EventForge can describe.
#[derive(Debug)]
pub struct KnownDriver {
    /// Lower-case file name; a trailing `*` matches any rest of the name.
    pub pattern: &'static str,
    /// What it is, as a noun phrase: "the NVIDIA graphics driver".
    pub what: &'static str,
    pub kind: DriverKind,
    /// How to get a newer version, in plain words.
    pub update: &'static str,
    /// The maker's own download page, opened only when the user clicks.
    pub url: Option<&'static str>,
}

const NVIDIA: Option<&str> = Some("https://www.nvidia.com/drivers");
const AMD: Option<&str> = Some("https://www.amd.com/en/support/download/drivers.html");
const INTEL: Option<&str> = Some("https://www.intel.com/content/www/us/en/support/detect.html");

const FROM_MAKER: &str =
    "Get the newest version from your PC or motherboard maker's support page (search for your model), or from Windows Update's optional driver updates.";
const FROM_INTEL: &str =
    "Install the newest version with Intel's driver assistant, or from your PC maker's support page.";
const SECURITY: &str =
    "Update the security program. If crashes go on, uninstall it to test (Microsoft Defender takes over automatically).";
const ANTICHEAT: &str =
    "Update the game and its anti-cheat. If crashes go on, uninstall the game (or its anti-cheat) to test.";
const TOOL: &str =
    "Update the tool, or uninstall it if you do not need it. Old versions of these tools are a known cause of blue screens.";

pub static KNOWN: &[KnownDriver] = &[
    // Graphics.
    KnownDriver { pattern: "nvlddmkm.sys", what: "the NVIDIA graphics driver", kind: DriverKind::Graphics, update: "Install the newest driver from NVIDIA (choose a clean install), or roll back if the crashes started after an update.", url: NVIDIA },
    KnownDriver { pattern: "nvhda*.sys", what: "NVIDIA's HDMI sound driver", kind: DriverKind::Audio, update: "It comes with the NVIDIA graphics driver: install the newest one from NVIDIA.", url: NVIDIA },
    KnownDriver { pattern: "nvvad*.sys", what: "NVIDIA's virtual sound driver", kind: DriverKind::Audio, update: "It comes with the NVIDIA graphics driver and app: install the newest one from NVIDIA.", url: NVIDIA },
    KnownDriver { pattern: "nvvhci.sys", what: "NVIDIA's virtual controller driver", kind: DriverKind::Graphics, update: "It comes with the NVIDIA app: update it, or install the newest driver from NVIDIA.", url: NVIDIA },
    KnownDriver { pattern: "atikmdag.sys", what: "the AMD Radeon graphics driver", kind: DriverKind::Graphics, update: "Install the newest driver from AMD, or roll back if the crashes started after an update.", url: AMD },
    KnownDriver { pattern: "atikmpag.sys", what: "the AMD Radeon graphics driver", kind: DriverKind::Graphics, update: "Install the newest driver from AMD, or roll back if the crashes started after an update.", url: AMD },
    KnownDriver { pattern: "amdkmdag.sys", what: "the AMD Radeon graphics driver", kind: DriverKind::Graphics, update: "Install the newest driver from AMD, or roll back if the crashes started after an update.", url: AMD },
    KnownDriver { pattern: "amdkmpfd.sys", what: "part of the AMD Radeon graphics driver", kind: DriverKind::Graphics, update: "Install the newest driver from AMD.", url: AMD },
    KnownDriver { pattern: "amdfendr*.sys", what: "part of the AMD Radeon software", kind: DriverKind::Graphics, update: "Install the newest driver from AMD.", url: AMD },
    KnownDriver { pattern: "amdpsp.sys", what: "AMD's chipset security driver", kind: DriverKind::Other, update: "Install the newest AMD chipset driver from AMD or your motherboard maker.", url: AMD },
    KnownDriver { pattern: "amdsata.sys", what: "AMD's disk controller driver", kind: DriverKind::Storage, update: "Install the newest AMD chipset driver from AMD or your motherboard maker.", url: AMD },
    KnownDriver { pattern: "amdxata.sys", what: "AMD's disk controller driver", kind: DriverKind::Storage, update: "Install the newest AMD chipset driver from AMD or your motherboard maker.", url: AMD },
    KnownDriver { pattern: "igdkmd*.sys", what: "the Intel graphics driver", kind: DriverKind::Graphics, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "dlkmd*.sys", what: "the DisplayLink USB display driver", kind: DriverKind::Graphics, update: "Install the newest DisplayLink driver from the dock or adapter maker.", url: None },
    KnownDriver { pattern: "dlidusb*.sys", what: "the DisplayLink USB display driver", kind: DriverKind::Graphics, update: "Install the newest DisplayLink driver from the dock or adapter maker.", url: None },
    // Network and Wi-Fi.
    KnownDriver { pattern: "rt640x64.sys", what: "the Realtek network (cable) driver", kind: DriverKind::Network, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "rt68cx*.sys", what: "the Realtek network (cable) driver", kind: DriverKind::Network, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "rtux64w10.sys", what: "the Realtek USB network driver", kind: DriverKind::Network, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "rtwlan*.sys", what: "the Realtek Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "rtwl*.sys", what: "the Realtek Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "netwtw*.sys", what: "the Intel Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "netwbw*.sys", what: "the Intel Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "netwns*.sys", what: "the Intel Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "e1d*.sys", what: "the Intel network (cable) driver", kind: DriverKind::Network, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "e1r*.sys", what: "the Intel network (cable) driver", kind: DriverKind::Network, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "e2f*.sys", what: "the Intel network (cable) driver", kind: DriverKind::Network, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "kfeco*.sys", what: "the Killer networking software driver", kind: DriverKind::Network, update: "Update or uninstall the Killer control software; the plain Intel driver works without it.", url: INTEL },
    KnownDriver { pattern: "athw*.sys", what: "the Qualcomm Atheros Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "qcamain*.sys", what: "the Qualcomm Atheros Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "bcmwl*.sys", what: "the Broadcom Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "mtkwl*.sys", what: "the MediaTek Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "mtkwecx.sys", what: "the MediaTek Wi-Fi driver", kind: DriverKind::Wireless, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "cfosspeed*.sys", what: "cFosSpeed, a network speed tool often bundled with motherboards", kind: DriverKind::Network, update: TOOL, url: None },
    KnownDriver { pattern: "wintun.sys", what: "a VPN network adapter (WireGuard and others)", kind: DriverKind::Network, update: "Update your VPN program, or uninstall it to test.", url: None },
    KnownDriver { pattern: "tap0901.sys", what: "the OpenVPN network adapter", kind: DriverKind::Network, update: "Update your VPN program, or uninstall it to test.", url: None },
    KnownDriver { pattern: "npcap.sys", what: "Npcap, a network capture driver", kind: DriverKind::Network, update: "Update Npcap (it comes with tools such as Wireshark), or uninstall it.", url: None },
    KnownDriver { pattern: "npf.sys", what: "WinPcap, an old network capture driver", kind: DriverKind::Network, update: "Uninstall WinPcap; it is no longer updated. Npcap replaces it.", url: None },
    // Storage.
    KnownDriver { pattern: "iastor*.sys", what: "the Intel Rapid Storage driver", kind: DriverKind::Storage, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "secnvme.sys", what: "the Samsung NVMe disk driver", kind: DriverKind::Storage, update: "Install the newest Samsung NVMe driver from Samsung's SSD support page, or uninstall it (Windows' own driver works too).", url: None },
    // Sound and Bluetooth.
    KnownDriver { pattern: "rtkvhd64.sys", what: "the Realtek sound driver", kind: DriverKind::Audio, update: FROM_MAKER, url: None },
    KnownDriver { pattern: "ibtusb.sys", what: "the Intel Bluetooth driver", kind: DriverKind::Bluetooth, update: FROM_INTEL, url: INTEL },
    KnownDriver { pattern: "btfilter.sys", what: "the Qualcomm Bluetooth driver", kind: DriverKind::Bluetooth, update: FROM_MAKER, url: None },
    // USB and serial.
    KnownDriver { pattern: "ser2pl*.sys", what: "the Prolific USB-to-serial cable driver", kind: DriverKind::Usb, update: "Install the newest driver from the cable maker, or unplug the cable to test.", url: None },
    KnownDriver { pattern: "vigembus.sys", what: "ViGEm, a virtual game controller driver", kind: DriverKind::Usb, update: "Update the program that installed it (game controller tools), or uninstall it.", url: None },
    // Security software.
    KnownDriver { pattern: "asw*.sys", what: "Avast or AVG antivirus", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "klif.sys", what: "Kaspersky security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "klhk.sys", what: "Kaspersky security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "kneps.sys", what: "Kaspersky security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "trufos.sys", what: "Bitdefender security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "gzflt.sys", what: "Bitdefender security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "bddevflt.sys", what: "Bitdefender security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "avc3.sys", what: "Bitdefender security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "eamonm.sys", what: "ESET security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "ehdrv.sys", what: "ESET security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "mfe*.sys", what: "McAfee security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "symefa*.sys", what: "Norton security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "srtsp*.sys", what: "Norton security software", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "mbam*.sys", what: "Malwarebytes", kind: DriverKind::Security, update: SECURITY, url: None },
    KnownDriver { pattern: "mwac.sys", what: "Malwarebytes", kind: DriverKind::Security, update: SECURITY, url: None },
    // Game anti-cheat.
    KnownDriver { pattern: "vgk.sys", what: "Riot Vanguard, the anti-cheat of Riot games", kind: DriverKind::AntiCheat, update: ANTICHEAT, url: None },
    KnownDriver { pattern: "easyanticheat*.sys", what: "Easy Anti-Cheat, used by many games", kind: DriverKind::AntiCheat, update: ANTICHEAT, url: None },
    KnownDriver { pattern: "bedaisy.sys", what: "BattlEye, the anti-cheat of several games", kind: DriverKind::AntiCheat, update: ANTICHEAT, url: None },
    KnownDriver { pattern: "faceit.sys", what: "the FACEIT anti-cheat", kind: DriverKind::AntiCheat, update: ANTICHEAT, url: None },
    // Virtual machines.
    KnownDriver { pattern: "vmx86.sys", what: "VMware's virtual machine driver", kind: DriverKind::Virtualization, update: "Update VMware, or uninstall it to test.", url: None },
    KnownDriver { pattern: "hcmon.sys", what: "VMware's USB driver", kind: DriverKind::Virtualization, update: "Update VMware, or uninstall it to test.", url: None },
    KnownDriver { pattern: "vbox*.sys", what: "VirtualBox", kind: DriverKind::Virtualization, update: "Update VirtualBox, or uninstall it to test.", url: Some("https://www.virtualbox.org/wiki/Downloads") },
    // Hardware tools.
    KnownDriver { pattern: "rtcore*.sys", what: "the driver of MSI Afterburner (RivaTuner)", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "ntiolib*.sys", what: "a driver of MSI's motherboard tools", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "msio*.sys", what: "a driver of MSI's motherboard tools", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "asio*.sys", what: "a driver of ASUS's motherboard tools (AI Suite, Armoury Crate)", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "atkwmiacpi*.sys", what: "an ASUS system utility driver", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "gdrv*.sys", what: "a driver of GIGABYTE's motherboard tools", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "cpuz*.sys", what: "the driver of CPU-Z", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "winring0*.sys", what: "WinRing0, a hardware access driver used by fan, RGB and monitoring tools", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    KnownDriver { pattern: "iqvw64*.sys", what: "an Intel network diagnostics driver", kind: DriverKind::HardwareTool, update: TOOL, url: None },
    // Virtual drives.
    KnownDriver { pattern: "sptd*.sys", what: "SPTD, a virtual drive driver used by old disc tools", kind: DriverKind::DiscTool, update: "Uninstall the disc tool that installed it; SPTD is a well-known cause of blue screens.", url: None },
    KnownDriver { pattern: "dtlite*.sys", what: "DAEMON Tools' virtual drive driver", kind: DriverKind::DiscTool, update: TOOL, url: None },
];

/// Windows' own kernel files and drivers (lower case). A crash "in" one of
/// these usually started somewhere else.
static WINDOWS: &[&str] = &[
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrnlpa.exe",
    "ntkrpamp.exe",
    "hal.dll",
    "halmacpi.dll",
    "kdcom.dll",
    "kd.dll",
    "kdnet.dll",
    "pshed.dll",
    "bootvid.dll",
    "clfs.sys",
    "tm.sys",
    "ci.dll",
    "skci.dll",
    "cng.sys",
    "ksecdd.sys",
    "ksecpkg.sys",
    "msrpc.sys",
    "werkernel.sys",
    "wdf01000.sys",
    "wdfldr.sys",
    "acpi.sys",
    "acpiex.sys",
    "pci.sys",
    "pdc.sys",
    "intelppm.sys",
    "amdppm.sys",
    "processr.sys",
    "partmgr.sys",
    "volmgr.sys",
    "volmgrx.sys",
    "volsnap.sys",
    "volume.sys",
    "mountmgr.sys",
    "disk.sys",
    "classpnp.sys",
    "storport.sys",
    "stornvme.sys",
    "storahci.sys",
    "ataport.sys",
    "pciide.sys",
    "spaceport.sys",
    "fvevol.sys",
    "rdyboost.sys",
    "iorate.sys",
    "ntfs.sys",
    "refs.sys",
    "fastfat.sys",
    "exfat.sys",
    "udfs.sys",
    "cdfs.sys",
    "fltmgr.sys",
    "fileinfo.sys",
    "wof.sys",
    "filecrypt.sys",
    "bindflt.sys",
    "wcifs.sys",
    "cldflt.sys",
    "luafv.sys",
    "npfs.sys",
    "msfs.sys",
    "ndis.sys",
    "netio.sys",
    "tcpip.sys",
    "tcpipreg.sys",
    "afd.sys",
    "afunix.sys",
    "http.sys",
    "fwpkclient.sys",
    "wfplwfs.sys",
    "nwifi.sys",
    "vwififlt.sys",
    "vwifibus.sys",
    "ndisuio.sys",
    "nsiproxy.sys",
    "netbt.sys",
    "pacer.sys",
    "mrxsmb.sys",
    "mrxsmb20.sys",
    "rdbss.sys",
    "srv2.sys",
    "srvnet.sys",
    "dxgkrnl.sys",
    "dxgmms1.sys",
    "dxgmms2.sys",
    "watchdog.sys",
    "basicdisplay.sys",
    "basicrender.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "cdd.dll",
    "usbxhci.sys",
    "ucx01000.sys",
    "usbhub3.sys",
    "usbport.sys",
    "usbhub.sys",
    "usbccgp.sys",
    "usbstor.sys",
    "uaspstor.sys",
    "hidclass.sys",
    "hidusb.sys",
    "hidparse.sys",
    "kbdclass.sys",
    "mouclass.sys",
    "kbdhid.sys",
    "mouhid.sys",
    "i8042prt.sys",
    "portcls.sys",
    "ks.sys",
    "ksthunk.sys",
    "hdaudbus.sys",
    "hdaudio.sys",
    "drmk.sys",
    "bthport.sys",
    "bthusb.sys",
    "wdfilter.sys",
    "wdboot.sys",
    "wdnisdrv.sys",
    "mpsdrv.sys",
    "mssecflt.sys",
    "ntosext.sys",
    "cmimcext.sys",
    "werkernel.sys",
    "storqosflt.sys",
    "bam.sys",
    "ahcache.sys",
    "peauth.sys",
    "msquic.sys",
    "condrv.sys",
    "mup.sys",
    "beep.sys",
    "null.sys",
    "vdrvroot.sys",
    "acpitime.sys",
    "intelpep.sys",
    "spaceparser.sys",
    "hvsocket.sys",
    "vmbus.sys",
    "winhvr.sys",
    "winhv.sys",
    "hvservice.sys",
    "vid.sys",
    "msgpioclx.sys",
    "serial.sys",
    "serenum.sys",
    "sdbus.sys",
    "sdstor.sys",
    "rspndr.sys",
    "mslldp.sys",
    "lltdio.sys",
    "tdx.sys",
    "wanarp.sys",
    "ndiswan.sys",
    "raspppoe.sys",
    "rasl2tp.sys",
    "raspptp.sys",
    "rassstp.sys",
    "netadaptercx.sys",
    "umbus.sys",
    "wmilib.sys",
    "swenum.sys",
    "compositebus.sys",
    "monitor.sys",
    "dam.sys",
    "csc.sys",
    "dfsc.sys",
    "fs_rec.sys",
    "intelide.sys",
    "mssmbios.sys",
    "acpipagr.sys",
];

/// Whether `name` is one of Windows' own kernel files or drivers.
pub fn is_windows(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    WINDOWS.iter().any(|w| w.eq_ignore_ascii_case(&l)) || l.starts_with("mcupdate_")
}

/// A known add-on driver by file name.
pub fn known(name: &str) -> Option<&'static KnownDriver> {
    let l = name.trim().to_ascii_lowercase();
    KNOWN.iter().find(|k| match k.pattern.split_once('*') {
        Some((prefix, suffix)) => {
            l.len() >= prefix.len() + suffix.len() && l.starts_with(prefix) && l.ends_with(suffix)
        }
        None => l == k.pattern,
    })
}

/// "fakegpu.sys" or "nvlddmkm.sys (the NVIDIA graphics driver)".
pub fn describe(name: &str) -> String {
    match known(name) {
        Some(k) => format!("{name} ({})", k.what),
        None => name.to_string(),
    }
}

/// What a module is, for people: the known description, or a plain guess.
pub fn role(name: &str) -> String {
    if let Some(k) = known(name) {
        return k.what.to_string();
    }
    if is_windows(name) {
        return "part of Windows".into();
    }
    "a driver added by a program or device".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match() {
        assert_eq!(known("NVLDDMKM.SYS").unwrap().kind, DriverKind::Graphics);
        assert_eq!(known("Netwtw14.sys").unwrap().kind, DriverKind::Wireless);
        assert_eq!(known("aswSP.sys").unwrap().kind, DriverKind::Security);
        assert!(known("nvlddmkm.sys.bak").is_none());
        assert!(known("fakegpu.sys").is_none());
        assert!(describe("igdkmd64.sys").contains("Intel graphics"));
        assert_eq!(describe("examplenet.sys"), "examplenet.sys");
    }

    #[test]
    fn windows_files() {
        assert!(is_windows("ntoskrnl.exe"));
        assert!(is_windows("Ntfs.sys"));
        assert!(is_windows("mcupdate_GenuineIntel.dll"));
        assert!(!is_windows("nvlddmkm.sys"));
        assert!(!is_windows("examplenet.sys"));
        assert_eq!(role("tcpip.sys"), "part of Windows");
    }

    #[test]
    fn every_entry_is_well_formed() {
        for k in KNOWN {
            assert_eq!(k.pattern, k.pattern.to_ascii_lowercase(), "{}", k.pattern);
            assert!(k.pattern.matches('*').count() <= 1, "{}", k.pattern);
            assert!(k.pattern.ends_with(".sys"), "{}", k.pattern);
            assert!(!k.what.is_empty() && !k.update.is_empty());
            assert!(k.url.is_none_or(|u| u.starts_with("https://")));
            assert!(
                !is_windows(k.pattern),
                "{} is listed as Windows too",
                k.pattern
            );
        }
    }
}
