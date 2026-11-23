//! Explained event IDs, grouped by area.
//!
//! Placeholders are used only where `classify::values` can fill them for
//! that provider; every text also reads well with the neutral default.

use super::EventInfo;
use crate::model::{Kind, Severity};

// Steps shared by many entries.
const IGNORE: &str = "You can safely ignore this.";
const IGNORE_UNLESS: &str =
    "You can safely ignore this unless you notice a problem at the same time.";
const NOT_THE_CAUSE: &str =
    "If something is not working, look at the other problems listed around the same time; this one is rarely the cause.";
const RESTART: &str = "Restart the PC.";
const WINDOWS_UPDATE: &str = "Install all updates in Settings > Windows Update.";
const OPTIONAL_DRIVERS: &str =
    "Install the optional driver updates in Settings > Windows Update > Advanced options > Optional updates.";
const MAKER_DRIVERS: &str =
    "Get the latest drivers (chipset, storage, graphics, network) from your PC or part maker's website.";
const BACKUP_NOW: &str = "Back up your important files now.";
const CHKDSK_SCAN: &str =
    "Open Command Prompt as administrator and run: chkdsk C: /scan (use the letter of the affected drive).";
const CABLES: &str =
    "On a desktop PC, check that the drive's data and power cables are firmly connected; for an external drive, try another cable and USB port.";
const SFC: &str = "Open Command Prompt as administrator and run: sfc /scannow";
const DISM: &str =
    "Open Command Prompt as administrator and run: DISM /Online /Cleanup-Image /RestoreHealth, then: sfc /scannow";
const MEMORY_TEST: &str =
    "Run Windows Memory Diagnostic (search for it in Start) to test the memory.";
const COOLING: &str =
    "Make sure the PC is not overheating: clean dust from the vents and fans and keep the air flow free.";
const NO_OVERCLOCK: &str =
    "If you have overclocked anything, set it back to normal speeds in the firmware (BIOS/UEFI) settings.";
const FIRMWARE: &str =
    "Update the PC's firmware (BIOS/UEFI) from the PC or motherboard maker's website.";
const GRAPHICS: &str =
    "Install the latest graphics driver from the maker of your graphics card (NVIDIA, AMD or Intel).";
const UPDATE_APP: &str = "Update the app to its latest version, or repair or reinstall it.";
const WU_RETRY: &str = "Restart the PC, then try again from Settings > Windows Update.";
const WU_TROUBLESHOOT: &str =
    "Run the Windows Update troubleshooter: Settings > System > Troubleshoot > Other troubleshooters.";
const NETWORK_CHECK: &str = "Check that the internet works in a browser.";
const ROUTER: &str = "Restart your router and the PC.";
const SERVICE_REPEAT: &str =
    "If it happens every time you start the PC, update or reinstall the program the service belongs to (search the web for the service name to find out).";
const DEFENDER_SCAN: &str =
    "Open Windows Security > Virus & threat protection and run a Quick scan.";
const DEFENDER_HISTORY: &str =
    "Open Windows Security > Virus & threat protection > Protection history to see what was found and what was done.";
const STARTUP_APPS: &str =
    "Open Task Manager > Startup apps and disable programs you do not need straight away.";
const WORK_PC: &str = "If this is a work or school PC, tell your IT department.";

pub static EVENTS: &[EventInfo] = &[
    // ----- Unexpected shutdowns and blue screens -----
    EventInfo {
        provider: "Microsoft-Windows-Kernel-Power",
        id: 41,
        kind: Kind::UnexpectedShutdown,
        severity: Severity::Critical,
        title: "Windows restarted without shutting down properly",
        what: "The PC started again, but Windows never got the chance to finish shutting down the time before.",
        cause: "Power was cut, the power button was held down, or the PC froze or crashed hard enough that Windows could not record why.",
        steps: &[
            "If you held the power button or the power went out, you can ignore this one.",
            "If it happens by itself, check that the power cable and plug are firm and try another socket.",
            "On a laptop, check the battery health and let it charge fully.",
            COOLING,
            "If it keeps happening, look in the timeline for blue screens or hardware errors just before it.",
        ],
    },
    EventInfo {
        provider: "EventLog",
        id: 6008,
        kind: Kind::UnexpectedShutdown,
        severity: Severity::Critical,
        title: "The previous shutdown was unexpected",
        what: "When Windows started, it found that the last session had ended without a normal shutdown.",
        cause: "A power cut, holding the power button, a freeze or a blue screen.",
        steps: &[
            "If you switched the PC off by hand or the power went out, you can ignore this one.",
            "If it happens by itself, check the power cable, socket and (on laptops) the battery.",
            COOLING,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-WER-SystemErrorReporting",
        id: 1001,
        kind: Kind::BlueScreen,
        severity: Severity::Critical,
        title: "Windows recovered from a blue screen",
        what: "Windows hit a problem it could not safely continue from, showed a blue screen and restarted.",
        cause: "Usually a faulty driver, faulty memory, overheating or damaged system files. The stop code tells more.",
        steps: &[
            WINDOWS_UPDATE,
            MAKER_DRIVERS,
            MEMORY_TEST,
            "If it keeps happening, search the web for the stop code shown in the details.",
        ],
    },
    EventInfo {
        provider: "BugCheck",
        id: 1001,
        kind: Kind::BlueScreen,
        severity: Severity::Critical,
        title: "The PC restarted after a blue screen",
        what: "Windows stopped with a blue screen and restarted. This record holds the stop code.",
        cause: "Usually a faulty driver, faulty memory, overheating or damaged system files.",
        steps: &[
            WINDOWS_UPDATE,
            MAKER_DRIVERS,
            MEMORY_TEST,
            "If it keeps happening, search the web for the stop code shown in the details.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Winlogon",
        id: 4005,
        kind: Kind::UnexpectedShutdown,
        severity: Severity::Critical,
        title: "The Windows sign-in process stopped unexpectedly",
        what: "The part of Windows that handles signing in and your desktop session closed unexpectedly, which ends the session.",
        cause: "Usually damaged system files, or a program that hooks into sign-in, such as security software.",
        steps: &[RESTART, DISM, "If you use security software other than Microsoft Defender, update or uninstall it to test."],
    },
    // ----- App crashes and hangs -----
    EventInfo {
        provider: "Application Error",
        id: 1000,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "{app} stopped working",
        what: "{app} closed suddenly because of an error.",
        cause: "Usually a bug in the app or in an add-on it loaded, sometimes a damaged install.",
        steps: &[
            "If it happened only once, just open the app again.",
            UPDATE_APP,
            WINDOWS_UPDATE,
        ],
    },
    EventInfo {
        provider: "Application Error",
        id: 1005,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "A program was closed because a file could not be read",
        what: "Windows could not read a file a program was using, so it closed the program.",
        cause: "The file was on a drive or network share that went away, or the disk had trouble reading it.",
        steps: &[
            "If the program runs from a USB stick, memory card or network drive, check that it is still connected.",
            CHKDSK_SCAN,
            "Reinstall the program if it keeps happening.",
        ],
    },
    EventInfo {
        provider: "Application Hang",
        id: 1002,
        kind: Kind::AppHang,
        severity: Severity::Warning,
        title: "{app} stopped responding and was closed",
        what: "{app} froze and stopped responding, and was then closed, either by you or by Windows.",
        cause: "The app was stuck waiting, for example on a slow disk, a network share or a heavy task, or it has a bug.",
        steps: &[
            "If it happened once, just open the app again.",
            UPDATE_APP,
            "Give it more time on heavy tasks; check in Task Manager whether the disk or memory is at 100%.",
        ],
    },
    EventInfo {
        provider: ".NET Runtime",
        id: 1026,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "{app} closed because of an error it did not handle",
        what: "{app} is built on .NET. It hit an error it did not handle, so .NET closed it.",
        cause: "A bug in the app, a missing or damaged file it needs, or settings it could not read.",
        steps: &[UPDATE_APP, "Install all updates in Settings > Windows Update to get .NET fixes."],
    },
    EventInfo {
        provider: ".NET Runtime",
        id: 1023,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "A .NET app hit a serious internal error",
        what: "An app built on .NET hit an internal error in .NET itself and was closed.",
        cause: "Often damaged .NET files, an add-on, or faulty memory.",
        steps: &[UPDATE_APP, "Install all updates in Settings > Windows Update to get .NET fixes.", DISM],
    },
    EventInfo {
        provider: "Windows Error Reporting",
        id: 1001,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Windows saved a problem report",
        what: "Windows collected information about a problem, such as an app crash, so it can be sent to Microsoft.",
        cause: "This is a follow-up note to another problem, not a problem of its own.",
        steps: &[IGNORE, "Look in the timeline for the crash or hang just before it."],
    },
    EventInfo {
        provider: "SideBySide",
        id: 33,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "A program could not start because a support file is missing",
        what: "A program could not start because a support package it depends on was not found.",
        cause: "Usually a missing Microsoft Visual C++ Redistributable, the package many programs need.",
        steps: &[
            "Install the latest Microsoft Visual C++ Redistributable (x64 and x86) from Microsoft's website.",
            "Reinstall the program that would not start.",
        ],
    },
    EventInfo {
        provider: "SideBySide",
        id: 35,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "A program could not start because of a bad setup file",
        what: "Windows could not prepare a program to run because one of its setup description files has an error.",
        cause: "A damaged program install or a damaged Visual C++ Redistributable.",
        steps: &[
            "Reinstall the program that would not start.",
            "Repair the Microsoft Visual C++ Redistributables in Settings > Apps > Installed apps.",
        ],
    },
    EventInfo {
        provider: "SideBySide",
        id: 59,
        kind: Kind::AppCrash,
        severity: Severity::Warning,
        title: "A program could not start because a setup file is damaged",
        what: "Windows could not read a description file a program needs in order to start.",
        cause: "A damaged program install.",
        steps: &[
            "Reinstall the program that would not start.",
            "Install the latest Microsoft Visual C++ Redistributable (x64 and x86) from Microsoft's website.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Resource-Exhaustion-Detector",
        id: 2004,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "Windows was running low on memory",
        what: "Windows found it was close to running out of memory and noted which programs were using the most.",
        cause: "Many programs or browser tabs open at once, a program using more and more memory over time, or a page file that is too small.",
        steps: &[
            "Close programs and browser tabs you are not using.",
            "Open Task Manager > Processes, sort by Memory, and see which program uses the most; restart or update it.",
            "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-RestartManager",
        id: 10010,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "An app could not be reopened after an install",
        what: "An installer closed an app to update files and then could not start it again for you.",
        cause: "Normal during installs and updates.",
        steps: &[IGNORE, "Open the app yourself if you need it."],
    },
    // ----- Windows Update and installs -----
    EventInfo {
        provider: "Microsoft-Windows-WindowsUpdateClient",
        id: 20,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "An update failed to install",
        what: "Windows Update could not install {update}.",
        cause: "Updates fail for many reasons: no room, an interrupted download, damaged system files or something blocking the installer.",
        steps: &[WU_RETRY, WU_TROUBLESHOOT, DISM],
    },
    EventInfo {
        provider: "Microsoft-Windows-WindowsUpdateClient",
        id: 24,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "An update failed to uninstall",
        what: "Windows Update could not remove {update}.",
        cause: "The update may be needed by other updates, or system files are damaged.",
        steps: &[WU_RETRY, DISM],
    },
    EventInfo {
        provider: "Microsoft-Windows-WindowsUpdateClient",
        id: 25,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "Windows Update could not check for updates",
        what: "Windows tried to look for new updates and the check failed.",
        cause: "Usually no internet connection at that moment, or a problem reaching Microsoft's servers.",
        steps: &[NETWORK_CHECK, WU_RETRY, WU_TROUBLESHOOT],
    },
    EventInfo {
        provider: "Microsoft-Windows-WindowsUpdateClient",
        id: 31,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "An update failed to download",
        what: "Windows Update could not download {update}.",
        cause: "Usually a connection problem, too little free space, or a download that was interrupted.",
        steps: &[NETWORK_CHECK, "Free up space on the C: drive: Settings > System > Storage.", WU_RETRY],
    },
    EventInfo {
        provider: "Microsoft-Windows-WindowsUpdateClient",
        id: 16,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "Windows Update could not connect",
        what: "Windows could not reach the update service, so it could not get updates on schedule.",
        cause: "Usually the PC was offline, asleep or behind a VPN or proxy at the time.",
        steps: &[NETWORK_CHECK, WU_RETRY, "If it keeps happening, turn off any VPN or proxy and try again."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Servicing",
        id: 3,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "A Windows update package failed to install",
        what: "Windows could not finish installing {update}.",
        cause: "Often damaged system files, too little space, or an install that was interrupted by a restart.",
        steps: &[WU_RETRY, DISM, WU_TROUBLESHOOT],
    },
    EventInfo {
        provider: "MsiInstaller",
        id: 11708,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "A program failed to install",
        what: "A program's installer did not finish, and the changes were undone.",
        cause: "The installer hit an error: often a program still running, too little space, missing permission, or a damaged installer file.",
        steps: &[
            RESTART,
            "Run the installer again; if it is a download, download it again first.",
            "Right-click the installer and choose Run as administrator.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-AppXDeploymentServer",
        id: 404,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "A Store app failed to install or update",
        what: "Windows could not install or update an app from the Microsoft Store or an app package.",
        cause: "Often the app was open at the time, the download was damaged, or the Store had a hiccup. Windows usually retries later.",
        steps: &[
            "Close the app and check for updates again in Microsoft Store > Library.",
            RESTART,
            "If it keeps failing, open Settings > Apps > Installed apps, open the app's Advanced options and choose Repair.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-AppXDeploymentServer",
        id: 401,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "An app package could not be added",
        what: "Windows could not add or update an app package, such as a Microsoft Store app.",
        cause: "Often the app was in use, the package was damaged, or there was not enough space. Windows usually retries later.",
        steps: &[
            "Close the app and check for updates again in Microsoft Store > Library.",
            RESTART,
            "Free up space on the C: drive: Settings > System > Storage.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Security-SPP",
        id: 8198,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Windows activation check failed",
        what: "Windows tried to check its activation (licence) and the check did not succeed.",
        cause: "Usually no internet at that moment. If Windows says it is activated, nothing is wrong.",
        steps: &[
            "Check Settings > System > Activation. If it says Windows is activated, you can ignore this.",
            "If it is not activated, connect to the internet and choose Troubleshoot on that page.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Security-SPP",
        id: 1014,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Windows could not refresh its licence information",
        what: "Windows tried to fetch licence information online and could not.",
        cause: "Usually the PC was offline or the connection was slow at the time.",
        steps: &[IGNORE, "If Settings > System > Activation shows a problem, connect to the internet and choose Troubleshoot there."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Security-SPP",
        id: 16385,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The licensing service could not schedule its next check",
        what: "The Windows licensing service could not book its next run.",
        cause: "A very common, harmless message that does not affect activation.",
        steps: &[IGNORE, "If Settings > System > Activation shows a problem, choose Troubleshoot there."],
    },
    // ----- Disks and storage -----
    EventInfo {
        provider: "disk",
        id: 7,
        kind: Kind::Disk,
        severity: Severity::Critical,
        title: "{disk} has a damaged area",
        what: "Windows found a part of {disk} that cannot be read or written reliably.",
        cause: "The disk is wearing out or damaged. A few such errors can grow into data loss.",
        steps: &[
            BACKUP_NOW,
            CHKDSK_SCAN,
            "Check the disk's health in Settings > System > Storage > Advanced storage settings > Disks & volumes > Properties.",
            "If these errors repeat, plan to replace the disk.",
        ],
    },
    EventInfo {
        provider: "disk",
        id: 9,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "{disk} did not respond in time",
        what: "{disk} did not answer Windows within the expected time.",
        cause: "A loose or faulty cable, a disk going to sleep, a storage driver problem, or a failing disk.",
        steps: &[BACKUP_NOW, CABLES, MAKER_DRIVERS],
    },
    EventInfo {
        provider: "disk",
        id: 11,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "The connection to {disk} had an error",
        what: "Windows got an error from the controller that connects {disk} to the PC.",
        cause: "Often a loose or faulty cable or USB port, a card reader with no card in it, or a failing disk.",
        steps: &[
            "If it is a card reader or USB drive you just plugged in or out, you can ignore a single one.",
            CABLES,
            BACKUP_NOW,
            MAKER_DRIVERS,
        ],
    },
    EventInfo {
        provider: "disk",
        id: 15,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "{disk} was not ready yet",
        what: "Windows tried to use {disk} before it was ready.",
        cause: "Common with USB drives and card readers that are still starting up.",
        steps: &[IGNORE_UNLESS, CABLES],
    },
    EventInfo {
        provider: "disk",
        id: 51,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "{disk} had an error while Windows was using it for memory",
        what: "Windows hit an error on {disk} while moving data between memory and the disk.",
        cause: "A loose cable, a USB drive that was removed, or a disk that is starting to fail.",
        steps: &[
            "If you removed a USB drive at that moment, you can ignore it.",
            BACKUP_NOW,
            CABLES,
            CHKDSK_SCAN,
        ],
    },
    EventInfo {
        provider: "disk",
        id: 52,
        kind: Kind::Disk,
        severity: Severity::Critical,
        title: "{disk} warns that it may fail soon",
        what: "{disk} itself reported that it expects to fail. Disks check their own health and this check has failed.",
        cause: "The disk is wearing out or damaged.",
        steps: &[
            BACKUP_NOW,
            "Plan to replace the disk soon; do not store new important files on it.",
            "Check its status in Settings > System > Storage > Advanced storage settings > Disks & volumes.",
        ],
    },
    EventInfo {
        provider: "disk",
        id: 153,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Windows had to retry reading or writing {disk}",
        what: "A read or write on {disk} did not succeed the first time, so Windows tried again.",
        cause: "Often a slow or busy disk, a power-saving setting, a loose cable or an outdated storage driver. Many of these can mean the disk is failing.",
        steps: &[
            "If you see only a few, keep an eye on it.",
            BACKUP_NOW,
            MAKER_DRIVERS,
            CABLES,
        ],
    },
    EventInfo {
        provider: "disk",
        id: 154,
        kind: Kind::Disk,
        severity: Severity::Critical,
        title: "{disk} failed to read or write because of a hardware error",
        what: "A read or write on {disk} failed, and the disk reported a hardware error.",
        cause: "The disk is damaged or failing, or its connection is faulty.",
        steps: &[BACKUP_NOW, CABLES, CHKDSK_SCAN, "If these errors repeat, replace the disk."],
    },
    EventInfo {
        provider: "disk",
        id: 157,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "{disk} was removed suddenly",
        what: "{disk} disappeared without being safely removed first.",
        cause: "Usually a USB drive or memory card that was unplugged, or a loose connection.",
        steps: &[
            "If you unplugged a drive, you can ignore this. Use Safely Remove Hardware next time to avoid losing data.",
            CABLES,
        ],
    },
    EventInfo {
        provider: "disk",
        id: 158,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "Two disks have the same identity",
        what: "Windows found two disks that carry the same internal ID.",
        cause: "Usually a disk that was copied (cloned) to another and both are connected.",
        steps: &[
            IGNORE_UNLESS,
            "If a cloned disk is no longer needed, disconnect it or wipe it.",
        ],
    },
    EventInfo {
        provider: "storahci|stornvme|iaStorAC|iaStorA|iaStorAVC|iaStorV|iaStorVD|nvme|nvmedisk|storport|amdsata|amd_sata|secnvme|samsungnvme",
        id: 129,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Windows had to reset the storage controller",
        what: "The storage controller, the part that talks to your drives, stopped responding, so Windows reset it. The PC may have frozen for a moment.",
        cause: "Often an outdated storage driver or SSD firmware, power-saving settings, a loose cable, or a failing drive.",
        steps: &[
            MAKER_DRIVERS,
            "Update your SSD's firmware with the tool from the SSD maker's website.",
            CABLES,
            BACKUP_NOW,
        ],
    },
    EventInfo {
        provider: "atapi|iaStor|iaStorA|iaStorAC|iaStorAVC|iaStorV|storahci|stornvme",
        id: 9,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "A drive did not respond in time",
        what: "A drive connected through the storage controller did not answer within the expected time.",
        cause: "A loose or faulty cable, a storage driver problem, or a failing drive.",
        steps: &[BACKUP_NOW, CABLES, MAKER_DRIVERS],
    },
    EventInfo {
        provider: "atapi|iaStorA|iaStorAC|iaStorAVC|iaStorV|storahci",
        id: 11,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "The storage controller reported an error",
        what: "The part that connects your drives to the PC reported an error.",
        cause: "Often a loose or faulty cable, an outdated storage driver, or a failing drive.",
        steps: &[CABLES, MAKER_DRIVERS, BACKUP_NOW],
    },
    EventInfo {
        provider: "Ntfs",
        id: 55,
        kind: Kind::Disk,
        severity: Severity::Critical,
        title: "Damage was found in the file system on {volume}",
        what: "Windows found damage in the structure that keeps track of files on {volume}.",
        cause: "Often a sudden power loss or a drive removed without ejecting. It can also be a sign of a failing disk.",
        steps: &[
            BACKUP_NOW,
            "Open Command Prompt as administrator and run: chkdsk C: /f (use the right drive letter). For the system drive, it runs at the next restart.",
            "If it comes back, check the disk's health and plan to replace it.",
        ],
    },
    EventInfo {
        provider: "Ntfs",
        id: 50,
        kind: Kind::Disk,
        severity: Severity::Critical,
        title: "Windows could not save all data to a drive",
        what: "Windows tried to write data to a drive and some of it was not saved. Files may be incomplete.",
        cause: "A drive removed without ejecting, a lost network connection, a loose cable, or a failing disk.",
        steps: &[
            "If you unplugged a drive at that moment, plug it back in, check your recent files and eject it properly next time.",
            CHKDSK_SCAN,
            BACKUP_NOW,
            CABLES,
        ],
    },
    EventInfo {
        provider: "Ntfs",
        id: 57,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Windows could not finish writing changes to a drive",
        what: "Windows could not save its record of recent changes to a drive, so some data may be damaged.",
        cause: "Most often a USB drive or memory card unplugged without ejecting, sometimes a failing disk.",
        steps: &[
            "If you unplugged a drive, plug it back in and use Safely Remove Hardware next time.",
            CHKDSK_SCAN,
        ],
    },
    EventInfo {
        provider: "Ntfs",
        id: 130,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "Windows repaired the file system on {volume}",
        what: "Windows found and repaired a problem in the file system on {volume}.",
        cause: "Usually after a sudden power loss or a drive removed without ejecting.",
        steps: &[
            "Nothing to do now; Windows fixed it.",
            "If this appears often for the same drive, back up its files and check the disk's health.",
        ],
    },
    EventInfo {
        provider: "Ntfs",
        id: 137,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "A drive's change log could not start",
        what: "A feature that records file changes on a drive could not start for that drive.",
        cause: "Common and usually harmless, often on drives that were not shut down cleanly.",
        steps: &[IGNORE_UNLESS, CHKDSK_SCAN],
    },
    EventInfo {
        provider: "Ntfs",
        id: 140,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Windows could not save changes to a drive in time",
        what: "Windows could not write its record of recent changes to a drive; the drive may have gone away.",
        cause: "Usually a USB drive unplugged without ejecting, a drive that went to sleep, or a failing disk.",
        steps: &[
            "If you unplugged a drive, you can ignore a single one. Use Safely Remove Hardware next time.",
            CHKDSK_SCAN,
            BACKUP_NOW,
        ],
    },
    EventInfo {
        provider: "volmgr",
        id: 46,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "Windows could not prepare to save blue screen details",
        what: "At startup, Windows could not set up the file it uses to save information after a blue screen.",
        cause: "Usually the page file is turned off, too small, or not on the system drive.",
        steps: &[
            "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory.",
            IGNORE_UNLESS,
        ],
    },
    EventInfo {
        provider: "volmgr",
        id: 49,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "The page file is not set up to save blue screen details",
        what: "Windows could not use the page file to save crash details, so a blue screen may leave no report.",
        cause: "The page file is off, too small, or not on the system drive.",
        steps: &[
            "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory.",
            "Keep some free space on the C: drive.",
        ],
    },
    EventInfo {
        provider: "volmgr",
        id: 161,
        kind: Kind::BlueScreen,
        severity: Severity::Warning,
        title: "Windows could not save the details of a blue screen",
        what: "After a blue screen, Windows tried to save a crash report file and failed.",
        cause: "Usually too little space or a page file that is off or too small. The crash itself is a separate problem.",
        steps: &[
            "Keep at least 15% of the C: drive free.",
            "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory.",
            "Look in the timeline for the blue screen itself.",
        ],
    },
    EventInfo {
        provider: "volsnap",
        id: 25,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Restore points or backup copies were deleted",
        what: "Windows had to delete stored snapshots of a drive (used for restore points and file history) because their space ran out.",
        cause: "Too little space set aside for restore points, or heavy disk activity at the time.",
        steps: &[
            "Open System Protection (search \"Create a restore point\" in Start) and make a new restore point.",
            "In that window, choose Configure and give restore points more space.",
            "Keep more free space on the drive.",
        ],
    },
    EventInfo {
        provider: "volsnap",
        id: 36,
        kind: Kind::Disk,
        severity: Severity::Warning,
        title: "Restore points stopped because their space limit was reached",
        what: "Windows stopped keeping snapshots of a drive (used for restore points) because the space set aside was full.",
        cause: "The space limit for restore points is too small.",
        steps: &[
            "Open System Protection (search \"Create a restore point\" in Start), choose Configure and give restore points more space.",
            "Make a new restore point afterwards.",
        ],
    },
    EventInfo {
        provider: "Wininit",
        id: 1001,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "Windows checked a drive for errors at startup",
        what: "Windows ran a disk check while starting up. The details show what it found and fixed.",
        cause: "A check was scheduled, often after an unexpected shutdown or a file system problem.",
        steps: &[
            "Nothing to do if the check finished.",
            "If it runs at every startup, back up your files and check the disk's health.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Defrag",
        id: 257,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "Drive optimisation was skipped",
        what: "Windows' scheduled drive optimisation could not run on a drive.",
        cause: "Usually harmless, for example on drives or setups where that step does not apply.",
        steps: &[IGNORE, "You can run it yourself from Start > Defragment and Optimize Drives."],
    },
    // ----- Hardware -----
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 1,
        kind: Kind::Hardware,
        severity: Severity::Critical,
        title: "A serious hardware error was reported",
        what: "A part of the PC reported a hardware error it could not fix. This usually comes with a blue screen or a sudden restart.",
        cause: "A hardware problem: overheating, an unstable overclock, power supply, processor, memory or another component.",
        steps: &[COOLING, NO_OVERCLOCK, FIRMWARE, MEMORY_TEST],
    },
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 17,
        kind: Kind::Hardware,
        severity: Severity::Info,
        title: "A connection inside the PC had a small error that was fixed",
        what: "A link between parts of the PC (the PCI Express bus that graphics cards and SSDs use) had an error, and the hardware corrected it.",
        cause: "Often harmless and linked to power-saving on the link. Many of them can point to a device, slot or driver problem.",
        steps: &[
            IGNORE_UNLESS,
            FIRMWARE,
            MAKER_DRIVERS,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 18,
        kind: Kind::Hardware,
        severity: Severity::Critical,
        title: "The processor reported a hardware error",
        what: "The processor reported an error it could not fix, so the PC had to stop.",
        cause: "Often an unstable overclock or undervolt, overheating, outdated firmware, or a processor, memory or power problem.",
        steps: &[NO_OVERCLOCK, COOLING, FIRMWARE, MEMORY_TEST],
    },
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 19,
        kind: Kind::Hardware,
        severity: Severity::Warning,
        title: "The processor fixed a hardware error",
        what: "The processor found a hardware error and corrected it, so nothing stopped.",
        cause: "Occasional ones are harmless. Many can mean an unstable overclock, overheating or a hardware fault starting.",
        steps: &[IGNORE_UNLESS, NO_OVERCLOCK, COOLING, FIRMWARE],
    },
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 46,
        kind: Kind::Hardware,
        severity: Severity::Critical,
        title: "The memory reported an error that could not be fixed",
        what: "The memory (RAM) had an error the hardware could not correct, so the PC had to stop.",
        cause: "Usually a faulty or badly seated memory module, or memory running faster than it can handle.",
        steps: &[NO_OVERCLOCK, COOLING, MEMORY_TEST, FIRMWARE],
    },
    EventInfo {
        provider: "Microsoft-Windows-WHEA-Logger",
        id: 47,
        kind: Kind::Hardware,
        severity: Severity::Warning,
        title: "The memory fixed an error",
        what: "The memory (RAM) had an error that the hardware was able to correct.",
        cause: "Occasional ones are harmless. Many can mean a memory module is starting to fail or is running too fast.",
        steps: &[IGNORE_UNLESS, MEMORY_TEST, NO_OVERCLOCK],
    },
    EventInfo {
        provider: "Microsoft-Windows-Kernel-Processor-Power",
        id: 37,
        kind: Kind::Hardware,
        severity: Severity::Info,
        title: "The processor was slowed down by the PC's firmware",
        what: "The PC's firmware limited the processor's speed for a while.",
        cause: "Usually power saving on battery or a weak charger, sometimes heat. Mostly harmless.",
        steps: &[
            IGNORE_UNLESS,
            "On a laptop, use the original charger and check the power mode in Settings > System > Power & battery.",
            COOLING,
        ],
    },
    // ----- Drivers and devices -----
    EventInfo {
        provider: "Microsoft-Windows-Kernel-PnP",
        id: 219,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "A driver failed to load for a device",
        what: "Windows could not load {driver} for a device at startup.",
        cause: "Often a device that is unplugged or asleep, a timing issue at startup, or an outdated driver. A single one is usually harmless.",
        steps: &[
            "If all your devices work, you can ignore this.",
            "If a device does not work, open Device Manager, look for a yellow warning sign and update that driver.",
            OPTIONAL_DRIVERS,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Kernel-PnP",
        id: 411,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "A device had a problem starting",
        what: "{device} had a problem starting with its driver.",
        cause: "Usually a missing, outdated or damaged driver, or a device that was unplugged.",
        steps: &[
            "If all your devices work, you can ignore this.",
            "Open Device Manager, find devices with a yellow warning sign and update or reinstall their driver.",
            OPTIONAL_DRIVERS,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Kernel-PnP",
        id: 225,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "An app stopped a device from being removed",
        what: "You (or Windows) tried to eject a device, but an app still had it open and blocked the removal.",
        cause: "A program was still using a file on the drive or the device.",
        steps: &[IGNORE, "Close programs using the drive before ejecting it."],
    },
    EventInfo {
        provider: "Microsoft-Windows-UserPnp",
        id: 20001,
        kind: Kind::Driver,
        severity: Severity::Info,
        title: "Windows installed or updated a driver",
        what: "Windows finished installing a driver for a device. Most of these are successful.",
        cause: "A new device was plugged in, or a driver came with an update.",
        steps: &[
            IGNORE,
            "If problems started right after this, roll the driver back in Device Manager > the device > Properties > Driver.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-UserPnp",
        id: 20003,
        kind: Kind::Driver,
        severity: Severity::Info,
        title: "Windows added a driver service for a device",
        what: "While setting up a device, Windows added the background part of its driver. Most of these are successful.",
        cause: "A new device was plugged in, or a driver came with an update.",
        steps: &[
            IGNORE,
            "If problems started right after this, roll the driver back in Device Manager > the device > Properties > Driver.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-DriverFrameworks-UserMode",
        id: 10110,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "A device driver crashed and was restarted",
        what: "A driver for a device (often a phone, printer, sensor or fingerprint reader) crashed, and Windows closed it. The device may have stopped for a moment.",
        cause: "Usually a buggy or outdated driver.",
        steps: &[
            "Unplug the device and plug it back in.",
            OPTIONAL_DRIVERS,
            "Get the latest driver from the device maker's website.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-DriverFrameworks-UserMode",
        id: 10111,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "A device went offline after its driver crashed",
        what: "{device} stopped working because its driver crashed. Windows will try to start it again.",
        cause: "Usually a buggy or outdated driver.",
        steps: &[
            "Unplug the device and plug it back in.",
            OPTIONAL_DRIVERS,
            "Get the latest driver from the device maker's website.",
        ],
    },
    EventInfo {
        provider: "Display",
        id: 4101,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The graphics driver stopped responding and recovered",
        what: "The screen may have gone black or frozen for a moment. The graphics driver stopped responding and Windows restarted it.",
        cause: "Usually the graphics driver, sometimes a heavy game, overheating or an overclocked graphics card.",
        steps: &[GRAPHICS, COOLING, NO_OVERCLOCK],
    },
    EventInfo {
        provider: "nvlddmkm",
        id: 13,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The NVIDIA graphics driver reported an error",
        what: "The NVIDIA graphics driver reported an error from the graphics card. Games or apps may have frozen or crashed.",
        cause: "Usually the graphics driver, an overclock, overheating or a game issue. Many in a row can mean a hardware problem.",
        steps: &[GRAPHICS, NO_OVERCLOCK, COOLING],
    },
    EventInfo {
        provider: "nvlddmkm",
        id: 14,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The NVIDIA graphics driver hit an error",
        what: "The NVIDIA graphics driver ran into an error while working with the graphics card.",
        cause: "Usually the graphics driver, an overclock or overheating.",
        steps: &[GRAPHICS, NO_OVERCLOCK, COOLING],
    },
    EventInfo {
        provider: "nvlddmkm",
        id: 153,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The NVIDIA graphics card had to be reset",
        what: "The NVIDIA graphics card stopped responding and was reset. The screen may have flickered or gone black.",
        cause: "Usually the graphics driver, an overclock, overheating, or a weak power supply under load.",
        steps: &[GRAPHICS, NO_OVERCLOCK, COOLING, "Check that the graphics card's power cables are firmly connected."],
    },
    // ----- Background services -----
    EventInfo {
        provider: "Service Control Manager",
        id: 7000,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} failed to start",
        what: "Windows tried to start {service} and it did not start.",
        cause: "Often the program it belongs to was removed or damaged, or the service is set up wrongly. Many such messages are harmless.",
        steps: &[IGNORE_UNLESS, SERVICE_REPEAT, RESTART],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7001,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} could not start because a service it needs failed",
        what: "{service} needs another service to run first, and that one failed to start.",
        cause: "A problem in the other service; look for a \"failed to start\" entry next to this one.",
        steps: &[IGNORE_UNLESS, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7009,
        kind: Kind::Service,
        severity: Severity::Info,
        title: "A background service took too long to start",
        what: "A service did not report that it was running within the time Windows allows.",
        cause: "Often a busy or slow startup. It usually starts a little later on its own.",
        steps: &[IGNORE_UNLESS, STARTUP_APPS, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7011,
        kind: Kind::Service,
        severity: Severity::Info,
        title: "A background service was slow to answer",
        what: "A service did not answer a request from Windows in time.",
        cause: "Usually a busy PC or slow disk at that moment. Common and mostly harmless.",
        steps: &[IGNORE_UNLESS, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7022,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} got stuck while starting",
        what: "{service} began to start but got stuck.",
        cause: "Often a slow startup, a damaged program, or a service waiting on the network or a device.",
        steps: &[RESTART, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7023,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} stopped with an error",
        what: "{service} ended and reported an error.",
        cause: "Depends on the service. Often missing hardware, a setting it cannot use, or a damaged program.",
        steps: &[IGNORE_UNLESS, RESTART, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7024,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} stopped with its own error",
        what: "{service} ended and gave an error code of its own.",
        cause: "Depends on the service; the code means something only to that service.",
        steps: &[IGNORE_UNLESS, RESTART, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7026,
        kind: Kind::Driver,
        severity: Severity::Info,
        title: "Some startup drivers did not load",
        what: "One or more drivers that are set to start with Windows did not load. The details list them.",
        cause: "Often leftover drivers from removed programs or devices. Usually harmless if everything works.",
        steps: &[
            "If all your devices work, you can ignore this.",
            "If a device does not work, update its driver in Device Manager.",
        ],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7031,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} stopped unexpectedly",
        what: "{service} closed unexpectedly. Windows will try to restart it.",
        cause: "A bug or crash in the service, or a problem with what it depends on.",
        steps: &[IGNORE_UNLESS, WINDOWS_UPDATE, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7032,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "Windows could not restart a background service",
        what: "A service stopped unexpectedly and Windows' attempt to restart it failed.",
        cause: "The service keeps failing, or it was already being restarted.",
        steps: &[RESTART, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7034,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} stopped unexpectedly",
        what: "{service} closed unexpectedly.",
        cause: "A bug or crash in the service, or a problem with what it depends on.",
        steps: &[IGNORE_UNLESS, WINDOWS_UPDATE, SERVICE_REPEAT],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7038,
        kind: Kind::Service,
        severity: Severity::Warning,
        title: "{service} could not sign in",
        what: "{service} runs under its own account and could not sign in with the saved password.",
        cause: "The account's password was changed or the account was removed.",
        steps: &[
            "If you changed a Windows password recently, update it in the service's settings (open Services from Start, then the service's Log On tab).",
            WORK_PC,
        ],
    },
    EventInfo {
        provider: "Service Control Manager",
        id: 7043,
        kind: Kind::Service,
        severity: Severity::Info,
        title: "{service} did not close properly at shutdown",
        what: "{service} did not finish closing when Windows shut down.",
        cause: "Usually a slow shutdown, often while updates were being installed. Mostly harmless.",
        steps: &[IGNORE_UNLESS, WINDOWS_UPDATE],
    },
    // ----- Slow startup and shutdown -----
    EventInfo {
        provider: "Microsoft-Windows-Winlogon",
        id: 6005,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Signing in was slowed by a Windows component",
        what: "A part of Windows that runs during sign-in took a long time to finish.",
        cause: "Often a slow disk, a network wait, pending updates, or a profile with many files.",
        steps: &[IGNORE_UNLESS, STARTUP_APPS, WINDOWS_UPDATE],
    },
    EventInfo {
        provider: "Microsoft-Windows-Winlogon",
        id: 6006,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "A part of sign-in took a long time",
        what: "A part of Windows that runs during sign-in or sign-out took a long time to finish. The details show which part and how long.",
        cause: "Often a slow disk, a network wait, pending updates, or a profile with many files.",
        steps: &[IGNORE_UNLESS, STARTUP_APPS, WINDOWS_UPDATE],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 101,
        kind: Kind::SlowStartup,
        severity: Severity::Warning,
        title: "An app slowed down Windows startup",
        what: "A program that starts with Windows took longer than usual and made the start slower. The details name it and show how long it took.",
        cause: "Programs that start automatically, especially after an update or when the disk is busy.",
        steps: &[
            STARTUP_APPS,
            "Update the program named in the details, or uninstall it if you do not need it.",
            "If it happens only once after an update, you can ignore it.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 102,
        kind: Kind::SlowStartup,
        severity: Severity::Warning,
        title: "A driver slowed down Windows startup",
        what: "A driver took longer than usual to get ready while Windows was starting. The details name it.",
        cause: "Often an outdated driver, a device that is slow to answer, or a driver from security or disk software.",
        steps: &[OPTIONAL_DRIVERS, MAKER_DRIVERS, "If the driver belongs to a program you do not use, uninstall that program."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 103,
        kind: Kind::SlowStartup,
        severity: Severity::Warning,
        title: "A background service slowed down Windows startup",
        what: "A service took longer than expected to start and made the start slower. The details name it.",
        cause: "Often a service from a program that does a lot of work at startup, or one waiting for the network.",
        steps: &[
            "Update the program the service belongs to, or uninstall it if you do not need it.",
            STARTUP_APPS,
            "If it happens only once after an update, you can ignore it.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 104,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Windows' own startup work took longer than usual",
        what: "Core parts of Windows took longer than usual to get ready during startup.",
        cause: "Often updates finishing, a busy or nearly full disk, or the first start after a big change.",
        steps: &["If it happens once after updates, you can ignore it.", WINDOWS_UPDATE, "Keep at least 15% of the C: drive free."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 105,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Startup speed-up work took longer than usual",
        what: "Windows preloads programs you use often to speed up startup, and that step took longer than usual.",
        cause: "Usually a busy or slow disk, or many changes since the last start.",
        steps: &[IGNORE_UNLESS, "Keep at least 15% of the C: drive free."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 106,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Background speed-up work slowed startup",
        what: "Windows' background preloading, which normally speeds things up, took longer than usual during startup.",
        cause: "Usually a busy or slow disk.",
        steps: &[IGNORE_UNLESS, "Keep at least 15% of the C: drive free."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 107,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Applying PC policy settings slowed startup",
        what: "Applying the PC's policy settings took longer than usual during startup.",
        cause: "Mostly on work or school PCs, often a slow network at startup.",
        steps: &[IGNORE_UNLESS, WORK_PC],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 108,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Applying your account's policy settings slowed sign-in",
        what: "Applying the policy settings for your account took longer than usual.",
        cause: "Mostly on work or school PCs, often a slow network at sign-in.",
        steps: &[IGNORE_UNLESS, WORK_PC],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 109,
        kind: Kind::SlowStartup,
        severity: Severity::Warning,
        title: "A device slowed down Windows startup",
        what: "A device took longer than usual to get ready while Windows was starting. The details name it.",
        cause: "Often a USB device, card reader, external drive or network adapter, or its driver.",
        steps: &[
            "Unplug devices you do not need at startup and see whether it gets faster.",
            OPTIONAL_DRIVERS,
            MAKER_DRIVERS,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 110,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "Early Windows startup took longer than usual",
        what: "An early step of Windows startup, which prepares the system before you sign in, took longer than usual.",
        cause: "Often updates being finished, or a slow or busy disk.",
        steps: &["If it happens once after updates, you can ignore it.", "Keep at least 15% of the C: drive free.", CHKDSK_SCAN],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 201,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "An app slowed down shutdown",
        what: "A program took a long time to close when Windows was shutting down. The details name it.",
        cause: "The program was saving work, waiting on something, or not answering.",
        steps: &["Close the program yourself before shutting down.", "Update the program named in the details."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 202,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "A device slowed down shutdown",
        what: "A device or its driver took a long time to switch off when Windows was shutting down.",
        cause: "Often a USB device, external drive or network adapter, or an outdated driver.",
        steps: &[OPTIONAL_DRIVERS, MAKER_DRIVERS],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 203,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "A background service slowed down shutdown",
        what: "A service took a long time to stop when Windows was shutting down. The details name it.",
        cause: "The service was finishing work, such as installing updates, or was not answering.",
        steps: &["If updates were installing, this is expected.", "Update the program the service belongs to."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 301,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "An app slowed down going to sleep",
        what: "A program took a long time to get ready when the PC was going to sleep.",
        cause: "The program was busy or not answering.",
        steps: &["Close the program named in the details before putting the PC to sleep.", "Update that program."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 302,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "A driver slowed down going to sleep",
        what: "A driver took a long time to get ready when the PC was going to sleep.",
        cause: "Usually an outdated driver.",
        steps: &[OPTIONAL_DRIVERS, MAKER_DRIVERS],
    },
    EventInfo {
        provider: "Microsoft-Windows-Diagnostics-Performance",
        id: 351,
        kind: Kind::SlowStartup,
        severity: Severity::Info,
        title: "A driver slowed down waking from sleep",
        what: "A driver took a long time to get going again when the PC woke from sleep.",
        cause: "Usually an outdated driver.",
        steps: &[OPTIONAL_DRIVERS, MAKER_DRIVERS],
    },
    // ----- Security -----
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1116,
        kind: Kind::Security,
        severity: Severity::Critical,
        title: "Microsoft Defender found a threat",
        what: "Microsoft Defender found malware or a possibly unwanted app on this PC.",
        cause: "A file, download, email attachment or program contained something harmful or unwanted.",
        steps: &[
            DEFENDER_HISTORY,
            "If the threat is not marked as removed or quarantined, choose Remove there.",
            "Run a Full scan from Windows Security > Virus & threat protection > Scan options.",
            "If it came from a download, delete that file and change passwords you typed recently.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1117,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Microsoft Defender dealt with a threat",
        what: "Microsoft Defender took action against malware or an unwanted app, for example by removing or quarantining it.",
        cause: "Something harmful or unwanted was found and handled.",
        steps: &[
            DEFENDER_HISTORY,
            "Run a Full scan from Windows Security > Virus & threat protection > Scan options to be sure nothing else is there.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1118,
        kind: Kind::Security,
        severity: Severity::Critical,
        title: "Microsoft Defender could not remove a threat",
        what: "Microsoft Defender tried to deal with malware or an unwanted app and the action failed.",
        cause: "The file may be in use, protected, or the threat is fighting back.",
        steps: &[
            RESTART,
            DEFENDER_HISTORY,
            "Run a Microsoft Defender Offline scan: Windows Security > Virus & threat protection > Scan options.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1119,
        kind: Kind::Security,
        severity: Severity::Critical,
        title: "Microsoft Defender hit a serious error removing a threat",
        what: "Microsoft Defender ran into a serious error while trying to deal with a threat.",
        cause: "The threat could not be handled normally.",
        steps: &[
            RESTART,
            "Run a Microsoft Defender Offline scan: Windows Security > Virus & threat protection > Scan options.",
            DEFENDER_HISTORY,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 5001,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Real-time virus protection was turned off",
        what: "Microsoft Defender's real-time protection, which checks files as you use them, was turned off.",
        cause: "Someone turned it off, another security program took over, or malware switched it off.",
        steps: &[
            "If you use another security program, this is expected.",
            "Otherwise turn it back on: Windows Security > Virus & threat protection > Manage settings.",
            DEFENDER_SCAN,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 2001,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Microsoft Defender could not update its threat list",
        what: "Microsoft Defender could not download the latest information it uses to recognise threats.",
        cause: "Usually no internet at the time. It will try again later.",
        steps: &[
            "Open Windows Security > Virus & threat protection > Protection updates and click Check for updates.",
            WINDOWS_UPDATE,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 2003,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Microsoft Defender could not update its scanning engine",
        what: "Microsoft Defender could not update the program that does its scanning.",
        cause: "Usually no internet at the time, or a pending restart.",
        steps: &[RESTART, "Open Windows Security > Virus & threat protection > Protection updates and click Check for updates."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 3002,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Part of Microsoft Defender's real-time protection failed",
        what: "A part of Microsoft Defender's real-time protection hit an error and stopped.",
        cause: "Often a pending restart after an update, or another security program interfering.",
        steps: &[RESTART, "Check Windows Security > Virus & threat protection for anything that needs action.", WINDOWS_UPDATE],
    },
    // ----- Network -----
    EventInfo {
        provider: "Microsoft-Windows-DNS-Client",
        id: 1014,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A website or server name could not be looked up in time",
        what: "Windows asked for the address of a name (like a website) and got no answer in time.",
        cause: "Usually a short network drop, Wi-Fi waking up, or a slow router. Very common.",
        steps: &[IGNORE_UNLESS, ROUTER],
    },
    EventInfo {
        provider: "Tcpip",
        id: 4199,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "Another device on the network is using this PC's address",
        what: "Windows found another device on the network using the same network address as this PC.",
        cause: "Usually an address set by hand on one of the devices, or a router hiccup.",
        steps: &[ROUTER, "If you set a fixed network address on this PC, switch it back to automatic in Settings > Network & internet."],
    },
    EventInfo {
        provider: "Microsoft-Windows-WLAN-AutoConfig",
        id: 8002,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The PC could not connect to a Wi-Fi network",
        what: "Windows tried to connect to a Wi-Fi network and the connection failed.",
        cause: "Weak signal, a wrong password, or the router not answering.",
        steps: &[IGNORE_UNLESS, ROUTER, "Forget the network in Settings > Network & internet > Wi-Fi and connect again."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Dhcp-Client",
        id: 1001,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The PC could not get a network address",
        what: "Windows asked the router for a network address and did not get one.",
        cause: "The router did not answer, the cable was unplugged, or Wi-Fi was not connected yet.",
        steps: &[IGNORE_UNLESS, ROUTER, "Check the network cable or Wi-Fi connection."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Time-Service",
        id: 129,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The clock could not find a time server",
        what: "Windows could not find a server to set the clock from.",
        cause: "Usually no internet at startup. It tries again later.",
        steps: &[IGNORE, "If the clock is wrong, open Settings > Time & language > Date & time and click Sync now."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Time-Service",
        id: 134,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The clock could not reach the time server",
        what: "Windows could not reach the server it uses to set the clock.",
        cause: "Usually no internet at startup. It tries again later.",
        steps: &[IGNORE, "If the clock is wrong, open Settings > Time & language > Date & time and click Sync now."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Time-Service",
        id: 36,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "The clock has not been set from the internet for a while",
        what: "Windows has not been able to set the clock from a time server for a long time.",
        cause: "The PC was offline, or time sync is blocked or turned off.",
        steps: &[
            "Open Settings > Time & language > Date & time, turn on Set time automatically and click Sync now.",
            NETWORK_CHECK,
        ],
    },
    // ----- Sign-in and user profiles -----
    EventInfo {
        provider: "Microsoft-Windows-User Profiles Service|User Profile Service",
        id: 1511,
        kind: Kind::Other,
        severity: Severity::Critical,
        title: "You were signed in with a temporary profile",
        what: "Windows could not load your user profile and signed you in with a temporary one. Files saved now may be lost when you sign out.",
        cause: "Your profile could not be read, often after a sudden shutdown, a disk problem, or security software locking files.",
        steps: &[
            "Do not save new files to the desktop or documents until this is fixed.",
            "Restart the PC; it often loads the normal profile again.",
            "If it keeps happening, back up the files in C:\\Users\\your name, then ask for help repairing the profile.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-User Profiles Service|User Profile Service",
        id: 1515,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "Windows saved a backup copy of a user profile",
        what: "Windows backed up a user's profile and will try the backup at the next sign-in.",
        cause: "The profile had a problem loading.",
        steps: &["Sign out and back in, or restart, and check your files and settings are there.", BACKUP_NOW],
    },
    EventInfo {
        provider: "Microsoft-Windows-User Profiles Service|User Profile Service",
        id: 1530,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A program kept a user's settings open at sign-out",
        what: "At sign-out, a program was still holding the user's settings file, so Windows released it.",
        cause: "Very common and harmless.",
        steps: &[IGNORE, "If sign-out is slow, check for programs that stay open in the background."],
    },
    EventInfo {
        provider: "Microsoft-Windows-User Profiles Service|User Profile Service",
        id: 1508,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "Windows could not load a user's settings",
        what: "Windows could not open a user's settings file while signing in.",
        cause: "The file was locked by another program or damaged.",
        steps: &[RESTART, BACKUP_NOW, CHKDSK_SCAN],
    },
    EventInfo {
        provider: "Microsoft-Windows-User Profiles Service|User Profile Service",
        id: 1534,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A component did not respond to a profile notice",
        what: "A part of Windows or a program did not handle a sign-in or sign-out notice properly.",
        cause: "Common and harmless.",
        steps: &[IGNORE, WINDOWS_UPDATE],
    },
    EventInfo {
        provider: "Microsoft-Windows-GroupPolicy",
        id: 1129,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Policy settings could not be applied without a network",
        what: "Windows could not apply policy settings because it could not reach the network.",
        cause: "Mostly matters on work or school PCs. Usually the network was not ready yet.",
        steps: &[IGNORE_UNLESS, WORK_PC],
    },
    EventInfo {
        provider: "Microsoft-Windows-GroupPolicy",
        id: 1055,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Policy settings could not be applied",
        what: "Windows could not apply policy settings because it could not find the computer's name on the network.",
        cause: "Mostly matters on work or school PCs. Usually a network or name lookup problem.",
        steps: &[IGNORE_UNLESS, WORK_PC],
    },
    EventInfo {
        provider: "Microsoft-Windows-GroupPolicy",
        id: 1096,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "A policy settings file could not be read",
        what: "Windows could not read a file that holds policy settings, so those settings were not applied.",
        cause: "The file is damaged, often after a sudden shutdown.",
        steps: &[WORK_PC, RESTART, SFC],
    },
    // ----- Common harmless noise -----
    EventInfo {
        provider: "Microsoft-Windows-DistributedCOM",
        id: 10016,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows component was refused a permission it asked for",
        what: "A part of Windows asked for a permission it is not given by design.",
        cause: "This is very common, harmless and expected on almost every PC. Microsoft says to leave it alone.",
        steps: &[IGNORE, "Do not change permissions to make it go away."],
    },
    EventInfo {
        provider: "Microsoft-Windows-DistributedCOM",
        id: 10010,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows component did not start in time",
        what: "A part of Windows that was asked to start did not report back in time.",
        cause: "This is very common and harmless, often during startup or after an update.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Microsoft-Windows-DistributedCOM",
        id: 10005,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows component could not start a disabled service",
        what: "A part of Windows tried to start a service that is turned off.",
        cause: "Usually harmless; a service was disabled on purpose, by you or by a program.",
        steps: &[IGNORE_UNLESS, "If a feature stopped working, check that its service is not disabled in Services."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Kernel-EventTracing",
        id: 2,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A diagnostic logging session could not start",
        what: "A background session that records diagnostic data could not start.",
        cause: "Very common and harmless; diagnostics for one feature are simply not recorded.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Microsoft-Windows-Kernel-EventTracing",
        id: 3,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A diagnostic logging session stopped",
        what: "A background session that records diagnostic data stopped because of an error.",
        cause: "Very common and harmless.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Schannel",
        id: 36887,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A secure connection was closed by the other side",
        what: "A website or server ended a secure connection with an alert.",
        cause: "Very common and usually harmless; websites refuse connections for many ordinary reasons.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Schannel",
        id: 36874,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A secure connection could not agree on encryption",
        what: "A program tried to make a secure connection to this PC, but the two sides had no encryption method in common.",
        cause: "Usually an old program or device. Harmless for most home users.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Schannel",
        id: 36871,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A secure connection could not be set up",
        what: "Windows could not prepare the credentials for a secure connection.",
        cause: "Often harmless. If it happens with a program that then fails to connect, that program may need an update.",
        steps: &[IGNORE_UNLESS, WINDOWS_UPDATE],
    },
    EventInfo {
        provider: "Microsoft-Windows-CAPI2",
        id: 513,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A backup helper could not read some system information",
        what: "While preparing for a backup or restore point, a helper could not read details about one system file.",
        cause: "A known, harmless message.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Microsoft-Windows-CAPI2",
        id: 4107,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Windows could not refresh its list of trusted certificates",
        what: "Windows tried to update its list of trusted website certificates and could not.",
        cause: "Usually no internet at that moment, or a wrong clock.",
        steps: &[IGNORE_UNLESS, "Make sure the date and time are correct in Settings > Time & language."],
    },
    EventInfo {
        provider: "Perflib",
        id: 1008,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Some performance counters could not be loaded",
        what: "Windows could not load the counters that measure one program's or service's performance.",
        cause: "Harmless; only the performance measurements for that item are missing.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Perflib",
        id: 1023,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A performance counter add-on could not be loaded",
        what: "Windows could not load an add-on that provides performance measurements.",
        cause: "Harmless; only those measurements are missing.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "WMI",
        id: 10,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A system monitoring rule could not be restarted",
        what: "A rule that watches system information could not be turned back on at startup.",
        cause: "Usually a leftover from a program that was removed. Harmless.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "ESENT",
        id: 455,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows database could not open a log file",
        what: "A small database Windows uses internally could not open one of its log files.",
        cause: "Very common and harmless; Windows recreates the file.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "ESENT",
        id: 490,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows database file could not be opened",
        what: "A program could not open one of its database files for reading and writing.",
        cause: "Usually harmless, often a permissions quirk in a background component.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "ESENT",
        id: 489,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A Windows database file could not be read",
        what: "A program could not open one of its database files.",
        cause: "Usually harmless, often a permissions quirk in a background component.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "VSS",
        id: 8193,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "The restore point and backup service hit an error",
        what: "The service that makes restore points and backup snapshots hit an error.",
        cause: "Often a permission problem or security software. Restore points or backups may have failed at that time.",
        steps: &[
            "Try making a restore point (search \"Create a restore point\" in Start) to see whether it works.",
            RESTART,
            SFC,
        ],
    },
    EventInfo {
        provider: "VSS",
        id: 12289,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "The restore point and backup service could not reach a drive",
        what: "The service that makes restore points and backup snapshots could not talk to a drive.",
        cause: "Often a removed USB drive, a card reader, or a drive with a problem.",
        steps: &[
            "If it mentions a removable drive or card reader, you can usually ignore it.",
            "Try making a restore point (search \"Create a restore point\" in Start) to see whether it works.",
            CHKDSK_SCAN,
        ],
    },
    EventInfo {
        provider: "VSS",
        id: 13,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The restore point and backup service could not start a helper",
        what: "A helper used for restore points and backups could not be started, often because Windows was shutting down.",
        cause: "Usually harmless, especially if it happened during shutdown.",
        steps: &[IGNORE_UNLESS, "Try making a restore point (search \"Create a restore point\" in Start) to see whether it works."],
    },
    EventInfo {
        provider: "Microsoft-Windows-PrintService",
        id: 372,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "A document failed to print",
        what: "A document sent to a printer could not be printed.",
        cause: "The printer was offline, out of paper, or its driver had a problem.",
        steps: &[
            "Check that the printer is on, connected and has paper.",
            "Restart the printer and the PC.",
            "Get the latest printer driver from the printer maker's website.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-PrintService",
        id: 808,
        kind: Kind::Other,
        severity: Severity::Warning,
        title: "The print system could not load a printer add-on",
        what: "The service that handles printing could not load a part of a printer driver.",
        cause: "A damaged or outdated printer driver.",
        steps: &[
            "Remove and add the printer again in Settings > Bluetooth & devices > Printers & scanners.",
            "Get the latest printer driver from the printer maker's website.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-TaskScheduler",
        id: 101,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A scheduled task failed to start",
        what: "A task set to run automatically could not start.",
        cause: "Often a leftover task from a removed program, or a task that needs a password or network that was not there.",
        steps: &[IGNORE_UNLESS, "Open Task Scheduler from Start and check the task named in the details."],
    },
    EventInfo {
        provider: "Microsoft-Windows-TaskScheduler",
        id: 103,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A run of a scheduled task failed to start",
        what: "One run of a task set to run automatically could not start.",
        cause: "Often a leftover task from a removed program, or a missing file.",
        steps: &[IGNORE_UNLESS, "Open Task Scheduler from Start and check the task named in the details."],
    },
    EventInfo {
        provider: "Microsoft-Windows-TaskScheduler",
        id: 203,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A scheduled task could not run its program",
        what: "A task set to run automatically started, but the program it should run could not be launched.",
        cause: "Usually the program was moved or uninstalled.",
        steps: &[IGNORE_UNLESS, "Open Task Scheduler from Start, find the task and delete it if its program is gone."],
    },
    EventInfo {
        provider: "Microsoft-Windows-HttpEvent",
        id: 15016,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A network sign-in method could not be prepared",
        what: "A Windows web component could not set up a sign-in method it uses on company networks.",
        cause: "Harmless on home PCs.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    // ----- More security -----
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1006,
        kind: Kind::Security,
        severity: Severity::Critical,
        title: "Microsoft Defender found harmful or unwanted software",
        what: "Microsoft Defender's scan found malware or software you may not want.",
        cause: "A file, download or program contained something harmful or unwanted.",
        steps: &[
            DEFENDER_HISTORY,
            "Run a Full scan from Windows Security > Virus & threat protection > Scan options.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1015,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Microsoft Defender saw suspicious behaviour",
        what: "Microsoft Defender noticed a program behaving in a way that malware often does.",
        cause: "Sometimes real malware, sometimes a normal program doing something unusual.",
        steps: &[DEFENDER_HISTORY, DEFENDER_SCAN],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1121,
        kind: Kind::Security,
        severity: Severity::Info,
        title: "Microsoft Defender blocked a risky action",
        what: "A protection rule in Microsoft Defender stopped a program from doing something often used by attacks.",
        cause: "The rule worked as intended. Sometimes it blocks a normal program by mistake.",
        steps: &[
            "Nothing to do if everything works.",
            "If a program you trust stopped working, check Windows Security > Virus & threat protection > Protection history.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 1123,
        kind: Kind::Security,
        severity: Severity::Info,
        title: "Controlled folder access blocked a program",
        what: "Microsoft Defender stopped a program from changing files in your protected folders.",
        cause: "The protection against ransomware worked. Sometimes it blocks a normal program you trust.",
        steps: &[
            "If you do not know the program, leave it blocked.",
            "If you trust it, allow it in Windows Security > Virus & threat protection > Ransomware protection > Allow an app.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 5010,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Scanning for spyware was turned off",
        what: "Microsoft Defender's scanning for malware and spyware was turned off.",
        cause: "Another security program took over, someone turned it off, or malware switched it off.",
        steps: &[
            "If you use another security program, this is expected.",
            "Otherwise open Windows Security > Virus & threat protection and turn protection back on.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-Windows Defender",
        id: 5012,
        kind: Kind::Security,
        severity: Severity::Warning,
        title: "Virus scanning was turned off",
        what: "Microsoft Defender's virus scanning was turned off.",
        cause: "Another security program took over, someone turned it off, or malware switched it off.",
        steps: &[
            "If you use another security program, this is expected.",
            "Otherwise open Windows Security > Virus & threat protection and turn protection back on.",
        ],
    },
    // ----- More updates and installs -----
    EventInfo {
        provider: "MsiInstaller",
        id: 11725,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "A program failed to uninstall",
        what: "A program's uninstaller did not finish.",
        cause: "Often the program was still running, or its install files are missing or damaged.",
        steps: &[
            RESTART,
            "Try again from Settings > Apps > Installed apps.",
            "If it still fails, reinstall the same version first and then uninstall it.",
        ],
    },
    EventInfo {
        provider: "MsiInstaller",
        id: 1004,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "An installed program checked for a missing part",
        what: "Windows Installer noticed that a part of an installed program was missing.",
        cause: "Very common and usually harmless; often a part that was never installed for this user.",
        steps: &[IGNORE, "If a program keeps showing an installer window when it starts, repair it in Settings > Apps > Installed apps."],
    },
    EventInfo {
        provider: "MsiInstaller",
        id: 1015,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Windows Installer could not connect to its service",
        what: "A program installer could not reach the Windows Installer service.",
        cause: "Usually a short timing issue. Harmless unless an install fails.",
        steps: &[IGNORE_UNLESS, RESTART],
    },
    EventInfo {
        provider: "Microsoft-Windows-TPM-WMI",
        id: 1795,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "The PC's firmware refused a Secure Boot update",
        what: "Windows tried to update the Secure Boot security keys stored in the PC's firmware, and the firmware returned an error. Windows will try again.",
        cause: "Usually outdated firmware (BIOS/UEFI) that does not accept the new keys.",
        steps: &[FIRMWARE, WINDOWS_UPDATE, "Restart the PC; Windows retries the update at startup."],
    },
    EventInfo {
        provider: "Microsoft-Windows-TPM-WMI",
        id: 1796,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "A Secure Boot update hit an error",
        what: "Windows could not finish updating the Secure Boot security keys. It will try again later.",
        cause: "An unexpected error, sometimes outdated firmware.",
        steps: &[RESTART, WINDOWS_UPDATE, FIRMWARE],
    },
    EventInfo {
        provider: "Microsoft-Windows-TPM-WMI",
        id: 1801,
        kind: Kind::UpdateFailed,
        severity: Severity::Warning,
        title: "Secure Boot certificates still need updating",
        what: "This PC's Secure Boot certificates, which check that Windows starts safely, have not been moved to the new 2023 versions yet.",
        cause: "Microsoft is replacing older certificates that expire. The update is rolled out in stages and may need a firmware update.",
        steps: &[WINDOWS_UPDATE, "Restart the PC a few times over the next days; the update finishes at startup.", FIRMWARE],
    },
    // ----- More drivers and devices -----
    EventInfo {
        provider: "Microsoft-Windows-Kernel-PnP",
        id: 442,
        kind: Kind::Driver,
        severity: Severity::Info,
        title: "A device's settings were not carried over after an update",
        what: "After a Windows update, Windows could not match one device's old settings to the new setup.",
        cause: "Common after big updates and usually harmless; Windows sets the device up again.",
        steps: &["If all your devices work, you can ignore this.", "If a device stopped working, update its driver in Device Manager."],
    },
    EventInfo {
        provider: "BTHUSB",
        id: 17,
        kind: Kind::Hardware,
        severity: Severity::Warning,
        title: "The Bluetooth adapter failed and was turned off",
        what: "The PC's Bluetooth adapter stopped working properly, so Windows stopped using it.",
        cause: "Usually the Bluetooth driver, a power-saving glitch, or a problem with the adapter.",
        steps: &[
            "Shut the PC down fully, wait a minute and start it again.",
            "Get the latest Bluetooth driver from the PC or adapter maker's website.",
            OPTIONAL_DRIVERS,
        ],
    },
    EventInfo {
        provider: "BTHUSB",
        id: 34,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The Bluetooth adapter lacks an optional feature",
        what: "The Bluetooth adapter does not support one optional low-energy mode.",
        cause: "A limitation of the adapter. Harmless for normal use.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    // ----- More network -----
    EventInfo {
        provider: "Netwtw04|Netwtw06|Netwtw08|Netwtw10|Netwtw12|Netwtw14",
        id: 5002,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The Wi-Fi adapter hit an error",
        what: "The Intel Wi-Fi adapter had an error and the connection may have dropped.",
        cause: "Usually the Wi-Fi driver, sometimes power saving or the router.",
        steps: &[
            "Get the latest Intel Wi-Fi driver from Intel's or the PC maker's website.",
            ROUTER,
            "In Device Manager > Network adapters > the Wi-Fi adapter > Power Management, untick \"Allow the computer to turn off this device to save power\".",
        ],
    },
    EventInfo {
        provider: "Netwtw04|Netwtw06|Netwtw08|Netwtw10|Netwtw12|Netwtw14",
        id: 5005,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "The Wi-Fi adapter stopped working properly",
        what: "The Intel Wi-Fi adapter hit an internal error and the connection may have dropped.",
        cause: "Usually the Wi-Fi driver, sometimes power saving.",
        steps: &[
            "Get the latest Intel Wi-Fi driver from Intel's or the PC maker's website.",
            "In Device Manager > Network adapters > the Wi-Fi adapter > Power Management, untick \"Allow the computer to turn off this device to save power\".",
            RESTART,
        ],
    },
    EventInfo {
        provider: "Netwtw04|Netwtw06|Netwtw08|Netwtw10|Netwtw12|Netwtw14",
        id: 6062,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The Wi-Fi driver noted a routine event",
        what: "The Intel Wi-Fi driver recorded a routine note about how it sends data.",
        cause: "Harmless; it does not affect the connection.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "e1dexpress|e1iexpress|e1rexpress|e1cexpress|e1qexpress|e2fexpress|e2fnexpress",
        id: 27,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The network cable was disconnected",
        what: "The wired network adapter lost its link: the cable, router or switch stopped answering.",
        cause: "A cable unplugged, the router restarting, the PC going to sleep, or a loose or faulty cable.",
        steps: &[
            "If you unplugged the cable or restarted the router, you can ignore this.",
            "If it happens often, try another network cable and router port.",
            "Get the latest network driver from the PC or motherboard maker's website.",
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-NDIS",
        id: 10400,
        kind: Kind::Driver,
        severity: Severity::Warning,
        title: "A network adapter stopped responding and was reset",
        what: "A network adapter stopped responding, so Windows reset it. The connection may have dropped for a moment.",
        cause: "Usually the network driver, power saving, or a problem with the adapter.",
        steps: &[
            "Get the latest network driver from the PC or adapter maker's website.",
            "In Device Manager > Network adapters > the adapter > Power Management, untick \"Allow the computer to turn off this device to save power\".",
            RESTART,
        ],
    },
    EventInfo {
        provider: "Microsoft-Windows-NDIS",
        id: 10317,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "A network adapter reported an internal error",
        what: "A network adapter, often a virtual one Windows creates for features like Wi-Fi Direct, reported an error.",
        cause: "Usually harmless, especially for virtual adapters.",
        steps: &[IGNORE_UNLESS, "Get the latest network driver from the PC or adapter maker's website."],
    },
    EventInfo {
        provider: "Microsoft-Windows-Dhcp-Client",
        id: 1003,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The PC could not renew its network address",
        what: "Windows tried to renew its network address with the router and got no answer.",
        cause: "The router did not answer, or the network was briefly down.",
        steps: &[IGNORE_UNLESS, ROUTER, "Check the network cable or Wi-Fi connection."],
    },
    EventInfo {
        provider: "Microsoft-Windows-DeviceSetupManager",
        id: 131,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Device details could not be downloaded",
        what: "Windows could not download extra details, such as icons and names, for a device.",
        cause: "Very common and harmless; devices work without these details.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    EventInfo {
        provider: "Microsoft-Windows-DeviceSetupManager",
        id: 200,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "The device information service could not be reached",
        what: "Windows could not reach the online service it uses to look up device details.",
        cause: "Usually no internet at that moment. Harmless.",
        steps: &[IGNORE, NOT_THE_CAUSE],
    },
    // ----- More startup and disk -----
    EventInfo {
        provider: "Microsoft-Windows-Kernel-Boot",
        id: 29,
        kind: Kind::Other,
        severity: Severity::Info,
        title: "Fast startup could not be used",
        what: "Windows could not use fast startup this time and did a full start instead.",
        cause: "Often after an unexpected shutdown, a power loss, or a change to the PC's hardware or settings.",
        steps: &[
            "If it happens once, you can ignore it.",
            "If it happens every time, turn fast startup off and on again: Control Panel > Power Options > Choose what the power buttons do.",
        ],
    },
    EventInfo {
        provider: "Chkdsk",
        id: 26226,
        kind: Kind::Disk,
        severity: Severity::Info,
        title: "Windows checked a drive for errors",
        what: "Windows ran a disk check on a drive while you kept working. The details show what it found.",
        cause: "A routine check, or one started because Windows suspected a problem.",
        steps: &[
            "Nothing to do if the details say no problems were found.",
            "If problems were found, Windows may ask to restart to fix them; let it.",
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::same_provider;

    const ALLOWED: &[&str] = &[
        "app", "module", "service", "device", "driver", "update", "code", "disk", "volume",
        "program", "seconds",
    ];
    const BANNED: &[&str] = &["bugcheck", "bug check", "irql", "hresult", "ntstatus"];

    fn placeholders(s: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = s;
        while let Some(i) = rest.find('{') {
            let after = &rest[i + 1..];
            match after.find('}') {
                Some(j) => {
                    out.push(&after[..j]);
                    rest = &after[j + 1..];
                }
                None => break,
            }
        }
        out
    }

    /// Which placeholders `classify::values` can fill for a provider.
    fn fillable(provider: &str, name: &str) -> bool {
        let any = |list: &[&str]| {
            provider
                .split('|')
                .any(|p| list.iter().any(|l| same_provider(p, l)))
        };
        match name {
            "service" | "program" => any(&["Service Control Manager"]),
            "app" | "module" => any(&[
                "Application Error",
                "Application Hang",
                "Windows Error Reporting",
                ".NET Runtime",
            ]),
            "disk" => any(&["disk", "Ntfs"]),
            "update" => any(&[
                "Microsoft-Windows-WindowsUpdateClient",
                "Microsoft-Windows-Servicing",
            ]),
            // Filled from named data fields that many providers use.
            _ => true,
        }
    }

    #[test]
    fn coverage_and_quality() {
        assert!(EVENTS.len() >= 130, "only {} events", EVENTS.len());
        for (i, e) in EVENTS.iter().enumerate() {
            let label = format!("{}/{}", e.provider, e.id);
            for t in [e.provider, e.title, e.what, e.cause] {
                assert!(!t.trim().is_empty(), "empty text in {label}");
            }
            assert!(
                (2..=5).contains(&e.steps.len()),
                "{label} has {} steps",
                e.steps.len()
            );
            assert!(e.title.chars().count() <= 70, "long title in {label}");
            assert!(
                !e.title.ends_with('.'),
                "title ends with a period in {label}"
            );
            let mut texts = vec![e.title, e.what, e.cause];
            texts.extend(e.steps.iter().copied());
            for t in &texts {
                assert!(!t.trim().is_empty(), "empty step in {label}");
                for p in placeholders(t) {
                    assert!(ALLOWED.contains(&p), "placeholder {{{p}}} in {label}");
                    assert!(
                        fillable(e.provider, p),
                        "{{{p}}} cannot be filled for {label}"
                    );
                }
            }
            let mut plain = vec![e.title, e.what];
            plain.extend(e.steps.iter().copied());
            for t in plain {
                let l = t.to_lowercase();
                for w in BANNED {
                    assert!(!l.contains(w), "jargon {w:?} in {label}");
                }
            }
            // No duplicate (provider alias, id) pairs.
            for other in &EVENTS[i + 1..] {
                if other.id != e.id {
                    continue;
                }
                for a in e.provider.split('|') {
                    for b in other.provider.split('|') {
                        assert!(!same_provider(a, b), "duplicate {a}/{} ", e.id);
                    }
                }
            }
            // Aliases inside one entry are distinct too.
            let aliases: Vec<&str> = e.provider.split('|').collect();
            for (j, a) in aliases.iter().enumerate() {
                assert!(!a.trim().is_empty(), "empty alias in {label}");
                for b in &aliases[j + 1..] {
                    assert!(!same_provider(a, b), "repeated alias {a} in {label}");
                }
            }
        }
    }

    #[test]
    fn texts_read_well_with_defaults() {
        for e in EVENTS {
            let mut texts = vec![e.title, e.what, e.cause];
            texts.extend(e.steps.iter().copied());
            for t in texts {
                let filled = crate::kb::fill(t, &[]);
                assert!(
                    !filled.contains('{'),
                    "unfilled text in {}/{}",
                    e.provider,
                    e.id
                );
                assert!(
                    !filled.contains("  "),
                    "double space in {}/{}",
                    e.provider,
                    e.id
                );
            }
        }
    }

    #[test]
    fn every_home_card_kind_has_entries() {
        for card in Kind::CARDS {
            let n = EVENTS
                .iter()
                .filter(|e| card.kinds().contains(&e.kind))
                .count();
            assert!(n >= 3, "{card:?} card has only {n} entries");
        }
    }

    #[test]
    fn sample_lookups() {
        use crate::kb::event;
        assert_eq!(
            event("Microsoft-Windows-Kernel-Power", 41).map(|e| e.kind),
            Some(Kind::UnexpectedShutdown)
        );
        assert_eq!(event("Kernel-Power", 41).map(|e| e.id), Some(41));
        assert_eq!(event("disk", 153).map(|e| e.kind), Some(Kind::Disk));
        assert_eq!(
            event("Disk", 7).map(|e| e.severity),
            Some(Severity::Critical)
        );
        assert_eq!(
            event("Microsoft-Windows-Ntfs", 55).map(|e| e.kind),
            Some(Kind::Disk)
        );
        assert_eq!(event("stornvme", 129).map(|e| e.kind), Some(Kind::Disk));
        assert_eq!(event("iaStorAVC", 129).map(|e| e.kind), Some(Kind::Disk));
        assert_eq!(
            event("Service Control Manager", 7031).map(|e| e.kind),
            Some(Kind::Service)
        );
        assert_eq!(
            event("Application Error", 1000).map(|e| e.kind),
            Some(Kind::AppCrash)
        );
        assert_eq!(
            event("Application Hang", 1002).map(|e| e.kind),
            Some(Kind::AppHang)
        );
        assert!(event(".NET Runtime", 1026).is_some_and(|e| e.title.contains("{app}")));
        assert_eq!(
            event("Microsoft-Windows-DistributedCOM", 10016).map(|e| (e.kind, e.severity)),
            Some((Kind::Other, Severity::Info))
        );
        assert_eq!(
            event("Microsoft-Windows-Windows Defender", 1116).map(|e| e.kind),
            Some(Kind::Security)
        );
        assert_eq!(
            event("Microsoft-Windows-WindowsUpdateClient", 20).map(|e| e.kind),
            Some(Kind::UpdateFailed)
        );
        assert!(event("Microsoft-Windows-Kernel-Power", 42).is_none());
        assert!(event("Contoso-Thing", 1).is_none());
    }

    #[test]
    fn filled_titles_read_naturally() {
        let e = crate::kb::event("Application Error", 1000).unwrap();
        assert_eq!(crate::kb::fill(e.title, &[]), "An app stopped working");
        assert_eq!(
            crate::kb::fill(e.title, &[("app", "Photo Viewer")]),
            "Photo Viewer stopped working"
        );
        let s = crate::kb::event("Service Control Manager", 7031).unwrap();
        assert_eq!(
            crate::kb::fill(s.title, &[]),
            "A background service stopped unexpectedly"
        );
        let d = crate::kb::event("disk", 7).unwrap();
        assert_eq!(
            crate::kb::fill(d.title, &[("disk", "Disk 1")]),
            "Disk 1 has a damaged area"
        );
    }
}
