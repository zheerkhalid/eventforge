//! Explained error codes: Windows Update / installer results and app crash
//! exception codes.
//!
//! An update code's `meaning` is added after "Windows gave the error code
//! 0x…:", and an exception code's `meaning` after the event's own cause, so
//! each reads as a full sentence on its own.

use super::CodeInfo;

const RETRY: &str = "Restart the PC, then try again from Settings > Windows Update.";
const TROUBLESHOOTER: &str =
    "Run the Windows Update troubleshooter: Settings > System > Troubleshoot > Other troubleshooters.";
const REPAIR: &str =
    "Open Command Prompt as administrator and run: DISM /Online /Cleanup-Image /RestoreHealth, then: sfc /scannow";
const SPACE: &str =
    "Free up space on the C: drive (at least 20 GB is a good target): Settings > System > Storage > Cleanup recommendations.";
const NETWORK: &str =
    "Check that the internet works in a browser, and turn off any VPN or proxy while updating.";
const CLOCK: &str =
    "Make sure the date, time and time zone are correct: Settings > Time & language.";
const SECURITY: &str =
    "If you use security software other than Microsoft Defender, pause or uninstall it while updating.";
const CATALOG: &str =
    "Download the update by its KB number from the Microsoft Update Catalog website and run it.";
const WAIT: &str = "Wait a while and try again; this often fixes itself.";
const REPAIR_INSTALL: &str =
    "If nothing else works, reinstall Windows while keeping files and apps: Settings > System > Recovery > Fix problems using Windows Update.";

pub static UPDATE_CODES: &[CodeInfo] = &[
    CodeInfo {
        code: 0x8007_0005,
        name: "E_ACCESSDENIED",
        meaning: "Access was denied. The installer was not allowed to change a file or setting, often because security software or a permission problem blocked it.",
        steps: &[RETRY, SECURITY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8007_0002,
        name: "ERROR_FILE_NOT_FOUND",
        meaning: "A file the update needed was missing, often because a download was incomplete or was cleaned away too early.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8007_0003,
        name: "ERROR_PATH_NOT_FOUND",
        meaning: "A folder the update needed could not be found, usually because downloaded update files are incomplete.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x800F_0922,
        name: "CBS_E_INSTALLERS_FAILED",
        meaning: "Part of the update could not be installed. Common reasons are too little room on the small hidden system partition, a VPN blocking the connection, or a needed Windows feature being turned off.",
        steps: &[RETRY, NETWORK, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x800F_081F,
        name: "CBS_E_SOURCE_MISSING",
        meaning: "Windows could not find the files it needed to finish, often when adding a feature such as .NET Framework 3.5.",
        steps: &[RETRY, NETWORK, REPAIR],
    },
    CodeInfo {
        code: 0x800F_0831,
        name: "CBS_E_STORE_CORRUPTION",
        meaning: "Information about an earlier update is missing or damaged, so this update could not build on it.",
        steps: &[REPAIR, CATALOG, REPAIR_INSTALL],
    },
    CodeInfo {
        code: 0x8007_3712,
        name: "ERROR_SXS_COMPONENT_STORE_CORRUPT",
        meaning: "The store of Windows parts that updates work from is damaged.",
        steps: &[REPAIR, RETRY, REPAIR_INSTALL],
    },
    CodeInfo {
        code: 0x8007_3701,
        name: "ERROR_SXS_ASSEMBLY_MISSING",
        meaning: "A Windows part that the update expected to find is missing.",
        steps: &[REPAIR, RETRY, CATALOG],
    },
    CodeInfo {
        code: 0x8007_371B,
        name: "ERROR_SXS_TRANSACTION_CLOSURE_INCOMPLETE",
        meaning: "Some pieces the update depends on are missing from Windows' store of system parts.",
        steps: &[REPAIR, RETRY, CATALOG],
    },
    CodeInfo {
        code: 0x8024_402C,
        name: "WU_E_PT_WINHTTP_NAME_NOT_RESOLVED",
        meaning: "Windows could not find the update server by name, usually a connection, DNS or proxy problem.",
        steps: &[NETWORK, "Restart your router, then try again.", RETRY],
    },
    CodeInfo {
        code: 0x8024_0034,
        name: "WU_E_DOWNLOAD_FAILED",
        meaning: "The update did not download completely.",
        steps: &[NETWORK, RETRY, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8024_A105,
        name: "",
        meaning: "Windows Update could not finish its work, usually because of a connection problem or an update service that got stuck.",
        steps: &[RETRY, NETWORK, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_05B4,
        name: "ERROR_TIMEOUT",
        meaning: "An update step took too long and was stopped.",
        steps: &[RETRY, NETWORK, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_0070,
        name: "ERROR_DISK_FULL",
        meaning: "There was not enough free space on the drive.",
        steps: &[SPACE, RETRY],
    },
    CodeInfo {
        code: 0x8007_000D,
        name: "ERROR_INVALID_DATA",
        meaning: "An update file was damaged or could not be read.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8007_0643,
        name: "ERROR_INSTALL_FAILURE",
        meaning: "The installer for this update reported a general failure. For recovery environment updates this often means the hidden recovery partition is too small.",
        steps: &[
            RETRY,
            "If the failed update is for the Windows Recovery Environment, check Microsoft's support page for that KB number before changing partitions.",
            REPAIR,
        ],
    },
    CodeInfo {
        code: 0x8007_0422,
        name: "ERROR_SERVICE_DISABLED",
        meaning: "A service that Windows Update needs is turned off.",
        steps: &[
            "Open Services (search for it in Start), find Windows Update, set Startup type to Manual and click Start.",
            "Do the same for Background Intelligent Transfer Service if it is disabled.",
            RETRY,
        ],
    },
    CodeInfo {
        code: 0x8007_0020,
        name: "ERROR_SHARING_VIOLATION",
        meaning: "A file the update needed was in use by another program, often security or backup software.",
        steps: &[RETRY, SECURITY, "Close other programs before updating."],
    },
    CodeInfo {
        code: 0x8024_200B,
        name: "WU_E_UH_INSTALLERFAILURE",
        meaning: "The installer inside the update failed.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8024_2016,
        name: "WU_E_UH_POSTREBOOTUNEXPECTEDSTATE",
        meaning: "After the restart, the update was not in the state Windows expected, so it was not finished.",
        steps: &[RETRY, REPAIR, CATALOG],
    },
    CodeInfo {
        code: 0x8024_4022,
        name: "WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL",
        meaning: "The update server was busy or briefly unavailable.",
        steps: &[WAIT, NETWORK],
    },
    CodeInfo {
        code: 0x8024_401C,
        name: "WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT",
        meaning: "The update server took too long to answer.",
        steps: &[WAIT, NETWORK],
    },
    CodeInfo {
        code: 0x8024_4018,
        name: "WU_E_PT_HTTP_STATUS_FORBIDDEN",
        meaning: "The update server refused the request, often because a proxy, firewall or network filter is in the way.",
        steps: &[NETWORK, SECURITY, RETRY],
    },
    CodeInfo {
        code: 0x8024_0438,
        name: "WU_E_PT_ENDPOINT_UNREACHABLE",
        meaning: "The update server could not be reached.",
        steps: &[NETWORK, WAIT, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_2EE2,
        name: "ERROR_INTERNET_TIMEOUT",
        meaning: "The connection to the update server timed out.",
        steps: &[NETWORK, WAIT, RETRY],
    },
    CodeInfo {
        code: 0x8007_2EFD,
        name: "ERROR_INTERNET_CANNOT_CONNECT",
        meaning: "Windows could not connect to the update server.",
        steps: &[NETWORK, SECURITY, WAIT],
    },
    CodeInfo {
        code: 0x8007_2F8F,
        name: "ERROR_INTERNET_SECURE_FAILURE",
        meaning: "A secure connection to the update server could not be made. A wrong date or time on the PC is the most common reason.",
        steps: &[CLOCK, NETWORK, RETRY],
    },
    CodeInfo {
        code: 0x80D0_2002,
        name: "",
        meaning: "The download stalled and timed out.",
        steps: &[NETWORK, RETRY, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_045B,
        name: "ERROR_SHUTDOWN_IN_PROGRESS",
        meaning: "The PC was shutting down or restarting while the update was being installed.",
        steps: &[RETRY, "Let the PC stay on until updates finish installing."],
    },
    CodeInfo {
        code: 0x8024_001E,
        name: "WU_E_SERVICE_STOP",
        meaning: "The update was interrupted because the update service or the PC was shutting down.",
        steps: &[RETRY, "Let the PC stay on until updates finish installing."],
    },
    CodeInfo {
        code: 0xC190_0101,
        name: "",
        meaning: "The Windows upgrade was rolled back, most often because a driver did not work with the new version.",
        steps: &[
            "Update all drivers first, especially graphics, network and storage, from the PC or part maker's website.",
            "Unplug devices you do not need (printers, USB drives, docks) during the upgrade.",
            SPACE,
            SECURITY,
        ],
    },
    CodeInfo {
        code: 0xC190_0208,
        name: "",
        meaning: "An app installed on the PC is not compatible with the new Windows version and blocked the upgrade.",
        steps: &[
            "Check the upgrade's compatibility message for the app's name, then update or uninstall that app.",
            SECURITY,
            RETRY,
        ],
    },
    CodeInfo {
        code: 0xC190_0223,
        name: "",
        meaning: "The upgrade files could not be downloaded, often because a VPN, network filter or blocked address got in the way.",
        steps: &[NETWORK, WAIT, RETRY],
    },
    CodeInfo {
        code: 0xC190_0200,
        name: "",
        meaning: "This PC does not meet the minimum requirements for that Windows version.",
        steps: &[
            "Check the requirements in the PC Health Check app or on Microsoft's website.",
            "Turn on TPM and Secure Boot in the firmware (BIOS/UEFI) settings if the PC supports them.",
        ],
    },
    CodeInfo {
        code: 0xC190_020E,
        name: "",
        meaning: "There was not enough free space for the Windows upgrade.",
        steps: &[SPACE, "Connect a USB drive with free space; the upgrade can use it for temporary files.", RETRY],
    },
    CodeInfo {
        code: 0xC190_0107,
        name: "",
        meaning: "A cleanup from an earlier upgrade attempt was still waiting for a restart.",
        steps: &["Restart the PC, then start the upgrade again.", SPACE],
    },
    CodeInfo {
        code: 0x8024_0017,
        name: "WU_E_NOT_APPLICABLE",
        meaning: "The update does not apply to this PC, for example because it is already installed or is for another version of Windows.",
        steps: &["You can usually ignore this.", RETRY],
    },
    CodeInfo {
        code: 0x8007_0652,
        name: "ERROR_INSTALL_ALREADY_RUNNING",
        meaning: "Another installation was already running, so this one had to wait.",
        steps: &["Wait for other installs to finish, then restart the PC.", RETRY],
    },
    CodeInfo {
        code: 0x8024_0016,
        name: "WU_E_INSTALL_NOT_ALLOWED",
        meaning: "Another installation was running, or the PC was waiting for a restart.",
        steps: &["Restart the PC to finish earlier installs.", RETRY],
    },
    CodeInfo {
        code: 0x800F_0900,
        name: "CBS_E_XML_PARSER_FAILURE",
        meaning: "Windows could not read a description file inside the update.",
        steps: &[REPAIR, RETRY, CATALOG],
    },
    CodeInfo {
        code: 0x800F_0988,
        name: "",
        meaning: "The update could not be fitted to the stored copies of earlier updates; cleaning up that store usually helps.",
        steps: &[
            "Open Command Prompt as administrator and run: DISM /Online /Cleanup-Image /StartComponentCleanup",
            RETRY,
            REPAIR,
        ],
    },
    CodeInfo {
        code: 0x800F_0982,
        name: "PSFX_E_MATCHING_COMPONENT_NOT_FOUND",
        meaning: "A Windows part the update needed to change could not be found, often after language packs were added or removed.",
        steps: &[RETRY, REPAIR, CATALOG],
    },
    CodeInfo {
        code: 0x800F_0986,
        name: "PSFX_E_APPLY_FORWARD_DELTA_FAILED",
        meaning: "Windows could not apply the changes in the update to an existing system file.",
        steps: &[REPAIR, RETRY, CATALOG],
    },
    CodeInfo {
        code: 0x800F_0985,
        name: "PSFX_E_APPLY_REVERSE_DELTA_FAILED",
        meaning: "Windows could not prepare an existing system file for the update.",
        steps: &[REPAIR, RETRY, CATALOG],
    },
    CodeInfo {
        code: 0x800F_0823,
        name: "CBS_E_NEW_SERVICING_STACK_REQUIRED",
        meaning: "The update needs a newer version of Windows' update installer first.",
        steps: &["Install the other available updates first, restart, then try this one again.", CATALOG],
    },
    CodeInfo {
        code: 0x8024_6007,
        name: "WU_E_DM_NOTDOWNLOADED",
        meaning: "The update had not been downloaded when Windows tried to install it.",
        steps: &[NETWORK, RETRY, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8024_0FFF,
        name: "WU_E_UNEXPECTED",
        meaning: "Windows Update hit an unexpected error.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8024_0022,
        name: "WU_E_ALL_UPDATES_FAILED",
        meaning: "None of the updates in this batch could be installed.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8024_0020,
        name: "WU_E_NO_INTERACTIVE_USER",
        meaning: "The update needed someone signed in to the PC and nobody was.",
        steps: &["Sign in and leave the PC on, then try again.", RETRY],
    },
    CodeInfo {
        code: 0x8007_0BC9,
        name: "ERROR_FAIL_REBOOT_REQUIRED",
        meaning: "The install failed and the PC must restart to undo its changes.",
        steps: &["Restart the PC (use Restart, not Shut down).", RETRY],
    },
    CodeInfo {
        code: 0x8007_0BC2,
        name: "ERROR_SUCCESS_REBOOT_REQUIRED",
        meaning: "The update needs a restart before it can finish.",
        steps: &["Restart the PC (use Restart, not Shut down).", RETRY],
    },
    CodeInfo {
        code: 0x8007_1A91,
        name: "ERROR_RM_NOT_ACTIVE",
        meaning: "A part of Windows that records changes to files was not working on the system drive.",
        steps: &[
            RETRY,
            "Open Command Prompt as administrator and run: chkdsk C: /scan",
            REPAIR,
        ],
    },
    CodeInfo {
        code: 0x8009_2004,
        name: "CRYPT_E_NOT_FOUND",
        meaning: "A signature or an earlier update this one depends on was not found.",
        steps: &["Install the other available updates first, restart, then try this one again.", CATALOG],
    },
    CodeInfo {
        code: 0x8007_139F,
        name: "ERROR_INVALID_STATE",
        meaning: "Windows Update or a part it uses was not in the right state to continue.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8007_0057,
        name: "E_INVALIDARG",
        meaning: "Windows Update was given a setting or value it could not use.",
        steps: &[RETRY, TROUBLESHOOTER, REPAIR],
    },
    CodeInfo {
        code: 0x8007_000E,
        name: "E_OUTOFMEMORY",
        meaning: "There was not enough memory to finish.",
        steps: &["Close other programs and restart the PC.", RETRY],
    },
    CodeInfo {
        code: 0x8007_0490,
        name: "ERROR_NOT_FOUND",
        meaning: "Something the update looked for was not found, often a damaged entry in Windows' store of system parts.",
        steps: &[REPAIR, RETRY, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_06BA,
        name: "RPC_S_SERVER_UNAVAILABLE",
        meaning: "A Windows service the update needed was not available.",
        steps: &[RETRY, TROUBLESHOOTER],
    },
    CodeInfo {
        code: 0x8007_0103,
        name: "ERROR_NO_MORE_ITEMS",
        meaning: "The driver offered is already installed, or the one you have is a better match.",
        steps: &["You can usually ignore this.", "If the device has a problem, get its driver from the device maker's website."],
    },
    CodeInfo {
        code: 0x8007_001F,
        name: "ERROR_GEN_FAILURE",
        meaning: "A device did not respond while its driver was being installed.",
        steps: &[
            "Unplug the device if you can, plug it back in and restart the PC.",
            "Get the driver from the device maker's website.",
        ],
    },
    CodeInfo {
        code: 0x8024_002E,
        name: "WU_E_WU_DISABLED",
        meaning: "A policy setting stops this PC from getting updates from Microsoft's servers.",
        steps: &[
            "On a work or school PC, ask your IT department.",
            "On a home PC, check whether an update-blocking tool or setting was used and undo it.",
        ],
    },
    CodeInfo {
        code: 0x8024_000B,
        name: "WU_E_CALL_CANCELLED",
        meaning: "The update was cancelled before it finished.",
        steps: &[RETRY, "Let the PC stay on until updates finish installing."],
    },
];

const UPDATE_APP: &str = "Update the app to its latest version, or repair or reinstall it.";
const VCREDIST: &str =
    "Install the latest Microsoft Visual C++ Redistributable (x64 and x86) from Microsoft's website.";
const ADDONS: &str = "Turn off or remove add-ons, plug-ins and mods the app uses, then try again.";
const MEM_TEST: &str =
    "If many different apps crash this way, run Windows Memory Diagnostic (search for it in Start).";

pub static EXCEPTION_CODES: &[CodeInfo] = &[
    CodeInfo {
        code: 0xC000_0005,
        name: "Access violation",
        meaning: "The app tried to use memory it was not allowed to use, a programming error in the app or in something loaded into it.",
        steps: &[UPDATE_APP, ADDONS, MEM_TEST],
    },
    CodeInfo {
        code: 0xC000_0374,
        name: "Heap corruption",
        meaning: "The app damaged its own memory bookkeeping, a programming error in the app or an add-on.",
        steps: &[UPDATE_APP, ADDONS, MEM_TEST],
    },
    CodeInfo {
        code: 0xC000_0409,
        name: "Stack buffer overrun / fail fast",
        meaning: "A safety check inside the app failed, so it closed itself on purpose rather than keep running in a broken state.",
        steps: &[UPDATE_APP, ADDONS, "Install all updates in Settings > Windows Update."],
    },
    CodeInfo {
        code: 0xC000_041D,
        name: "Fatal user callback exception",
        meaning: "An error happened while Windows was handing a message to the app, often in an add-on, overlay or old component.",
        steps: &[UPDATE_APP, "Turn off overlays (game, chat, recording) and screen tools, then try again.", ADDONS],
    },
    CodeInfo {
        code: 0xC000_0135,
        name: "DLL not found",
        meaning: "A support file (DLL) the app needs to start was missing.",
        steps: &[UPDATE_APP, VCREDIST, "Install the .NET Desktop Runtime if the app asks for it."],
    },
    CodeInfo {
        code: 0xC000_0142,
        name: "DLL initialization failed",
        meaning: "A support file the app loads failed to start, so the app could not open.",
        steps: &["Restart the PC, then try again.", UPDATE_APP, VCREDIST],
    },
    CodeInfo {
        code: 0xC000_0139,
        name: "Entry point not found",
        meaning: "A support file the app loaded is the wrong version and lacks something the app needs.",
        steps: &[UPDATE_APP, VCREDIST, "Install all updates in Settings > Windows Update."],
    },
    CodeInfo {
        code: 0xC000_007B,
        name: "Bad image format",
        meaning: "A program file is damaged, or a 32-bit and 64-bit support file were mixed up.",
        steps: &[UPDATE_APP, VCREDIST],
    },
    CodeInfo {
        code: 0xC000_001D,
        name: "Illegal instruction",
        meaning: "The app tried to use a processor feature this PC does not have, or its program file is damaged.",
        steps: &[UPDATE_APP, "Check that the app supports your processor; some new games need recent processor features."],
    },
    CodeInfo {
        code: 0xC000_0096,
        name: "Privileged instruction",
        meaning: "The app tried to do something only Windows itself may do, usually a sign of a damaged program or a bad add-on.",
        steps: &[UPDATE_APP, ADDONS],
    },
    CodeInfo {
        code: 0x8000_0003,
        name: "Breakpoint",
        meaning: "The app stopped at a point its developers left for debugging, usually because it found a problem it did not expect.",
        steps: &[UPDATE_APP, "If it repeats, report it to the app's developer."],
    },
    CodeInfo {
        code: 0xE043_4352,
        name: ".NET exception",
        meaning: "An error inside a .NET app was not handled, so the app closed.",
        steps: &[UPDATE_APP, "Install all updates in Settings > Windows Update to get .NET fixes."],
    },
    CodeInfo {
        code: 0xE043_4F4D,
        name: ".NET exception (older .NET)",
        meaning: "An error inside an app built on an older .NET version was not handled, so the app closed.",
        steps: &[UPDATE_APP, "Install all updates in Settings > Windows Update to get .NET fixes."],
    },
    CodeInfo {
        code: 0xE06D_7363,
        name: "C++ exception",
        meaning: "The app reported an error of its own and nothing in the app handled it.",
        steps: &[UPDATE_APP, ADDONS, VCREDIST],
    },
    CodeInfo {
        code: 0xC000_00FD,
        name: "Stack overflow",
        meaning: "The app ran out of its working space, often from a task that kept repeating itself endlessly.",
        steps: &[UPDATE_APP, "If it happens with one file or project, try opening a different one."],
    },
    CodeInfo {
        code: 0xC000_0017,
        name: "Out of memory",
        meaning: "The app could not get the memory it asked for.",
        steps: &["Close other programs and try again.", "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory."],
    },
    CodeInfo {
        code: 0xC000_012D,
        name: "Commitment limit",
        meaning: "Windows ran out of memory to hand out, including the page file on disk.",
        steps: &["Close other programs and try again.", "Make sure Windows manages the page file: search Start for \"Adjust the appearance and performance of Windows\" > Advanced > Virtual memory.", "Free up space on the C: drive."],
    },
    CodeInfo {
        code: 0xC000_0602,
        name: "Fail fast",
        meaning: "The app noticed it was in a broken state and closed itself at once.",
        steps: &[UPDATE_APP, "Install all updates in Settings > Windows Update."],
    },
    CodeInfo {
        code: 0xC000_0420,
        name: "Assertion failure",
        meaning: "A check the developers built into the app failed, so it stopped.",
        steps: &[UPDATE_APP, "If it repeats, report it to the app's developer."],
    },
    CodeInfo {
        code: 0xC000_0006,
        name: "In-page error",
        meaning: "The app's files could not be read from the disk or network drive while it was running.",
        steps: &[
            "If the app runs from a USB stick or network drive, copy it to the PC or check the connection.",
            "Open Command Prompt as administrator and run: chkdsk C: /scan",
            UPDATE_APP,
        ],
    },
    CodeInfo {
        code: 0xC000_0094,
        name: "Integer divide by zero",
        meaning: "The app tried to divide a number by zero, a programming error.",
        steps: &[UPDATE_APP, "If it repeats, report it to the app's developer."],
    },
    CodeInfo {
        code: 0xC000_008E,
        name: "Float divide by zero",
        meaning: "The app tried to divide a number by zero, a programming error.",
        steps: &[UPDATE_APP, "If it repeats, report it to the app's developer."],
    },
    CodeInfo {
        code: 0x4000_0015,
        name: "Fatal app exit",
        meaning: "The app ended itself after an error it could not recover from.",
        steps: &[UPDATE_APP, VCREDIST],
    },
    CodeInfo {
        code: 0xC000_0022,
        name: "Access denied",
        meaning: "The app was not allowed to open a file or resource it needed.",
        steps: &["Restart the PC, then try again.", "If you use security software other than Microsoft Defender, check whether it blocked the app.", UPDATE_APP],
    },
    CodeInfo {
        code: 0xC000_0008,
        name: "Invalid handle",
        meaning: "The app used something it had already closed or never opened, a programming error.",
        steps: &[UPDATE_APP, ADDONS],
    },
    CodeInfo {
        code: 0xC000_000D,
        name: "Invalid parameter",
        meaning: "The app passed a bad value to a system function and was stopped for safety.",
        steps: &[UPDATE_APP, VCREDIST],
    },
    CodeInfo {
        code: 0xC000_0025,
        name: "Noncontinuable exception",
        meaning: "The app tried to carry on after an error that cannot be carried on from.",
        steps: &[UPDATE_APP, ADDONS],
    },
    CodeInfo {
        code: 0xC000_0194,
        name: "Possible deadlock",
        meaning: "Parts of the app were stuck waiting on each other.",
        steps: &[UPDATE_APP, ADDONS],
    },
    CodeInfo {
        code: 0xC06D_007E,
        name: "Delay-load module not found",
        meaning: "A support file the app loads on demand was missing.",
        steps: &[UPDATE_APP, VCREDIST],
    },
    CodeInfo {
        code: 0xC06D_007F,
        name: "Delay-load procedure not found",
        meaning: "A support file the app loads on demand is the wrong version.",
        steps: &[UPDATE_APP, VCREDIST],
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const BANNED: &[&str] = &["bugcheck", "irql", "hresult", "ntstatus"];

    fn check(list: &[CodeInfo], what: &str) {
        let mut seen = HashSet::new();
        for c in list {
            assert!(
                seen.insert(c.code),
                "duplicate {what} code 0x{:08X}",
                c.code
            );
            assert!(
                !c.meaning.trim().is_empty(),
                "empty meaning 0x{:08X}",
                c.code
            );
            assert!(
                c.meaning.trim_end().ends_with('.'),
                "meaning 0x{:08X} is not a sentence",
                c.code
            );
            assert!(
                (2..=5).contains(&c.steps.len()),
                "0x{:08X} has {} steps",
                c.code,
                c.steps.len()
            );
            let mut texts = vec![c.meaning];
            texts.extend(c.steps.iter().copied());
            for t in texts {
                assert!(!t.trim().is_empty());
                assert!(
                    !t.contains('{'),
                    "placeholder in code text 0x{:08X}",
                    c.code
                );
                let l = t.to_lowercase();
                for w in BANNED {
                    assert!(!l.contains(w), "jargon {w:?} in 0x{:08X}", c.code);
                }
            }
        }
    }

    #[test]
    fn update_codes_coverage_and_quality() {
        assert!(
            UPDATE_CODES.len() >= 45,
            "only {} update codes",
            UPDATE_CODES.len()
        );
        check(UPDATE_CODES, "update");
        for code in [
            0x8007_0005,
            0x8007_0002,
            0x800F_0922,
            0x800F_081F,
            0x800F_0831,
            0x8007_3712,
            0x8024_402C,
            0x8024_0034,
            0x8024_A105,
            0x8007_05B4,
            0x8007_0070,
            0x8007_000D,
            0x8007_0643,
            0x8007_0422,
            0x8007_0020,
            0x8024_200B,
            0x8024_4022,
            0x8007_2EE2,
            0x8007_2EFD,
            0x8007_2F8F,
            0x8007_045B,
            0xC190_0101,
            0xC190_0208,
            0xC190_0223,
            0xC190_0200,
            0x8024_0017,
            0x8007_0652,
            0x8007_371B,
            0x800F_0900,
            0x800F_0988,
            0x8024_6007,
            0x8024_001E,
            0x8024_2016,
            0x8024_0FFF,
            0x800F_0986,
            0x8007_0BC9,
            0x8007_1A91,
            0x8007_3701,
            0x800F_0982,
            0x8009_2004,
            0x8007_139F,
            0x8024_0016,
        ] {
            assert!(
                crate::kb::update_error(code).is_some(),
                "missing 0x{code:08X}"
            );
        }
    }

    #[test]
    fn exception_codes_coverage_and_quality() {
        assert!(
            EXCEPTION_CODES.len() >= 20,
            "only {} exception codes",
            EXCEPTION_CODES.len()
        );
        check(EXCEPTION_CODES, "exception");
        for c in EXCEPTION_CODES {
            assert!(
                !c.name.is_empty(),
                "exception 0x{:08X} needs a name",
                c.code
            );
        }
        for code in [
            0xC000_0005,
            0xC000_0374,
            0xC000_0409,
            0xC000_041D,
            0xC000_0135,
            0xC000_0142,
            0xC000_001D,
            0xC000_0096,
            0x8000_0003,
            0xE043_4352,
            0xE06D_7363,
            0xC000_00FD,
            0xC000_0017,
            0xC000_0602,
            0xC000_0420,
            0xC000_0006,
            0xC000_007B,
            0xC000_0094,
            0x4000_0015,
            0xC000_0022,
        ] {
            assert!(crate::kb::exception(code).is_some(), "missing 0x{code:08X}");
        }
    }

    #[test]
    fn sample_lookups() {
        assert_eq!(
            crate::kb::update_error(0x800f0922).map(|c| c.name),
            Some("CBS_E_INSTALLERS_FAILED")
        );
        assert_eq!(
            crate::kb::exception(0xc0000005).map(|c| c.name),
            Some("Access violation")
        );
        assert!(crate::kb::update_error(0x1234_5678).is_none());
    }
}
