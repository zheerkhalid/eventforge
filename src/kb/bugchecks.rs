//! Explained blue-screen stop codes.
//!
//! Titles are shown after "Blue screen: ", so they describe what went wrong
//! in plain words. `address_param` is set only where the parameter is known
//! to hold an address inside the code that crashed.

use super::BugCheckInfo;

const UPDATE_DRIVERS: &str =
    "Install all updates in Settings > Windows Update, including the optional driver updates.";
const MAKER_DRIVERS: &str =
    "Get the latest drivers (graphics, chipset, network, storage) from your PC or part maker's website.";
const ROLL_BACK: &str =
    "If it started after a new driver, device or program, undo that change: roll the driver back in Device Manager or uninstall the program.";
const MEMORY_TEST: &str =
    "Run Windows Memory Diagnostic (search for it in Start) to test the memory.";
const SFC: &str =
    "Open Command Prompt as administrator and run: sfc /scannow, then: DISM /Online /Cleanup-Image /RestoreHealth";
const BACKUP: &str = "Back up your important files now, in case the disk is failing.";
const CHKDSK: &str =
    "Open Command Prompt as administrator and run: chkdsk C: /scan to check the system drive.";
const NO_OVERCLOCK: &str =
    "If you have overclocked the processor, memory or graphics card, set them back to normal speeds in the firmware (BIOS/UEFI) settings.";
const COOLING: &str =
    "Make sure the PC is not overheating: clean dust from the vents and fans and keep the air flow free.";
const FIRMWARE: &str =
    "Update the PC's firmware (BIOS/UEFI) from the PC or motherboard maker's website.";
const GRAPHICS: &str =
    "Install the latest graphics driver from the maker of your graphics card (NVIDIA, AMD or Intel).";
const ANTIVIRUS: &str =
    "If you use security software other than Microsoft Defender, update it or uninstall it to test.";
const ONE_OFF: &str = "If it happened only once, keep using the PC normally and watch for repeats.";

pub static BUGCHECKS: &[BugCheckInfo] = &[
    BugCheckInfo {
        code: 0x1,
        name: "APC_INDEX_MISMATCH",
        title: "A driver left Windows in an inconsistent state",
        what: "A driver or part of Windows did not tidy up properly after a task, and Windows stopped to avoid damage.",
        cause: "Usually a faulty driver. Graphics drivers and some security programs are common causes.",
        steps: &[UPDATE_DRIVERS, GRAPHICS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xA,
        name: "IRQL_NOT_LESS_OR_EQUAL",
        title: "A driver or part of Windows used memory it should not have",
        what: "Something running at the core of Windows tried to reach memory it was not allowed to touch at that moment.",
        cause: "Most often a faulty or outdated driver. Less often faulty memory or an unstable overclock.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: Some(4),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x19,
        name: "BAD_POOL_HEADER",
        title: "Windows found damaged memory bookkeeping",
        what: "Windows keeps notes about the memory it lends out. Those notes were found damaged, so it stopped.",
        cause: "Usually a driver that wrote past the memory it was given. Security software and faulty memory are other causes.",
        steps: &[UPDATE_DRIVERS, ANTIVIRUS, ROLL_BACK, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x1A,
        name: "MEMORY_MANAGEMENT",
        title: "Windows found a serious memory problem",
        what: "The part of Windows that manages memory found something badly wrong and stopped.",
        cause: "Often faulty or badly seated memory (RAM). A driver or a failing disk can also cause it.",
        steps: &[MEMORY_TEST, NO_OVERCLOCK, UPDATE_DRIVERS, SFC],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x1E,
        name: "KMODE_EXCEPTION_NOT_HANDLED",
        title: "A driver hit an error Windows could not handle",
        what: "A driver or part of Windows ran into an error at the core of the system, and nothing caught it.",
        cause: "Usually a faulty or outdated driver. Sometimes faulty memory.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x24,
        name: "NTFS_FILE_SYSTEM",
        title: "Windows had a problem reading or writing files on a drive",
        what: "The part of Windows that keeps track of files on the drive ran into an error it could not recover from.",
        cause: "Often damage on the drive's file system or a failing disk. Disk tools and security software can also cause it.",
        steps: &[BACKUP, CHKDSK, "Check the drive's health: if Windows warns about the disk, or the disk is old, plan to replace it.", SFC],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x2E,
        name: "DATA_BUS_ERROR",
        title: "A memory error was found",
        what: "Windows saw an error while reading from memory and stopped.",
        cause: "Almost always faulty memory (RAM), or another part that is not working properly.",
        steps: &[MEMORY_TEST, "If you recently added memory, remove it or reseat it, then test again.", NO_OVERCLOCK],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x35,
        name: "NO_MORE_IRP_STACK_LOCATIONS",
        title: "Too many drivers were stacked on one task",
        what: "A request passed through more drivers than Windows had room for, so Windows stopped.",
        cause: "Usually a driver that watches files or disks, such as security, backup or encryption software.",
        steps: &[ANTIVIRUS, "Update or uninstall backup, encryption or disk tools you recently installed.", UPDATE_DRIVERS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x3B,
        name: "SYSTEM_SERVICE_EXCEPTION",
        title: "A driver or part of Windows hit an error during a request",
        what: "While handling a request from a program, a driver or part of Windows hit an error and Windows stopped.",
        cause: "Most often a graphics driver or security software. Sometimes damaged Windows files.",
        steps: &[GRAPHICS, UPDATE_DRIVERS, ANTIVIRUS, SFC],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x3D,
        name: "INTERRUPT_EXCEPTION_NOT_HANDLED",
        title: "A device signal was handled wrongly",
        what: "When a device signalled Windows, the code handling that signal hit an error and Windows stopped.",
        cause: "Usually a faulty driver for a device, or the device itself.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x3F,
        name: "NO_MORE_SYSTEM_PTES",
        title: "Windows ran out of a kind of internal memory",
        what: "Windows ran out of one kind of internal space it uses to keep track of memory.",
        cause: "Usually a driver that keeps taking this space and never gives it back.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, "Restart the PC regularly until the faulty driver is updated."],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x44,
        name: "MULTIPLE_IRP_COMPLETE_REQUESTS",
        title: "A driver finished the same task twice",
        what: "A driver reported a task as done twice, which should never happen, so Windows stopped.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, ANTIVIRUS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x4A,
        name: "IRQL_GT_ZERO_AT_SYSTEM_SERVICE",
        title: "A driver returned to a program in the wrong state",
        what: "A driver finished a request for a program but left Windows in a state it should not be in.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x4E,
        name: "PFN_LIST_CORRUPT",
        title: "Windows' list of memory pages was damaged",
        what: "The list Windows uses to track every page of memory was found damaged.",
        cause: "Often faulty memory (RAM). A faulty driver can also cause it.",
        steps: &[MEMORY_TEST, NO_OVERCLOCK, UPDATE_DRIVERS],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x50,
        name: "PAGE_FAULT_IN_NONPAGED_AREA",
        title: "A driver or part of Windows used memory that was not there",
        what: "Something at the core of Windows tried to use memory that was not valid, and Windows stopped.",
        cause: "Often a faulty driver or security software. Faulty memory or a failing disk can also cause it.",
        steps: &[UPDATE_DRIVERS, ANTIVIRUS, MEMORY_TEST, SFC],
        address_param: Some(3),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x6B,
        name: "PROCESS1_INITIALIZATION_FAILED",
        title: "Windows could not finish starting",
        what: "Windows stopped very early during startup because a key step failed.",
        cause: "Usually damaged system files, often after an interrupted update or a disk problem.",
        steps: &[
            "Let Windows try Automatic Repair: it starts by itself after two or three failed starts.",
            "From the recovery screen, choose Troubleshoot > Advanced options > Uninstall Updates if it began after an update.",
            "If Windows starts again, back up your files and run: sfc /scannow from an administrator Command Prompt.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x74,
        name: "BAD_SYSTEM_CONFIG_INFO",
        title: "Windows' settings database is damaged",
        what: "Windows could not read its own settings correctly and stopped.",
        cause: "Usually damaged settings files, after a sudden power loss, a disk problem or a bad change to settings.",
        steps: &[
            "Restart the PC once; if it keeps happening, let Windows Automatic Repair run.",
            "From the recovery screen, try Troubleshoot > Advanced options > System Restore to go back to an earlier point.",
            CHKDSK,
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x77,
        name: "KERNEL_STACK_INPAGE_ERROR",
        title: "Windows could not read part of itself back from the disk",
        what: "Windows needed data it had stored on the disk and could not read it back.",
        cause: "Usually a failing disk, a loose cable, or faulty memory.",
        steps: &[BACKUP, CHKDSK, "On a desktop PC, check that the disk cables are firmly connected.", MEMORY_TEST],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x7A,
        name: "KERNEL_DATA_INPAGE_ERROR",
        title: "Windows could not read needed data from the disk",
        what: "Windows tried to load data it had put on the disk earlier, and the read failed.",
        cause: "Most often a failing disk, a loose or faulty cable, or a storage driver problem. Sometimes faulty memory.",
        steps: &[BACKUP, CHKDSK, "On a desktop PC, check that the disk cables are firmly connected.", MEMORY_TEST],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x7B,
        name: "INACCESSIBLE_BOOT_DEVICE",
        title: "Windows lost access to the drive it starts from",
        what: "While starting, Windows could not reach the drive it is installed on.",
        cause: "Often a changed storage setting in the firmware (BIOS/UEFI), a storage driver problem after an update, or a failing drive.",
        steps: &[
            "If you changed firmware (BIOS/UEFI) settings, such as the storage mode, change them back.",
            "Let Windows Automatic Repair run, or choose Troubleshoot > Advanced options > Uninstall Updates if it began after an update.",
            "If the drive is old or makes noises, back up what you can and have it checked.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x7D,
        name: "INSTALL_MORE_MEMORY",
        title: "Windows did not find enough memory to run",
        what: "Windows found less working memory than it needs to start.",
        cause: "Faulty or badly seated memory, or memory the PC does not recognise.",
        steps: &["Reseat the memory modules or remove any recently added ones.", MEMORY_TEST],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x7E,
        name: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        title: "A driver hit an error Windows could not recover from",
        what: "Part of Windows or a driver ran into an error while working in the background, and Windows stopped to protect your files.",
        cause: "Usually an outdated or faulty driver, most often for graphics, network or storage.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x7F,
        name: "UNEXPECTED_KERNEL_MODE_TRAP",
        title: "The processor hit an error Windows could not handle",
        what: "The processor reported an error at the very core of Windows, one that should never happen.",
        cause: "Often hardware: faulty memory, overheating or an unstable overclock. Sometimes a faulty driver.",
        steps: &[MEMORY_TEST, COOLING, NO_OVERCLOCK, UPDATE_DRIVERS],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x8E,
        name: "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
        title: "A driver hit an error Windows could not handle",
        what: "Code running at the core of Windows hit an error that nothing caught.",
        cause: "Usually a faulty driver. Faulty memory is another common cause.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x9C,
        name: "MACHINE_CHECK_EXCEPTION",
        title: "The processor reported a hardware error",
        what: "The processor found an error in the hardware it could not fix and stopped the PC.",
        cause: "A hardware fault: processor, memory, overheating, power supply or an unstable overclock.",
        steps: &[COOLING, NO_OVERCLOCK, FIRMWARE, MEMORY_TEST],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x9E,
        name: "USER_MODE_HEALTH_MONITOR",
        title: "A vital part of Windows stopped responding",
        what: "A part of Windows that must keep running stopped responding for too long, so Windows restarted.",
        cause: "Often a disk that is very slow or failing, or a driver that holds things up.",
        steps: &[BACKUP, CHKDSK, UPDATE_DRIVERS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x9F,
        name: "DRIVER_POWER_STATE_FAILURE",
        title: "A driver did not handle sleep or wake properly",
        what: "When the PC went to sleep, woke up or shut down, a driver did not respond in time.",
        cause: "Usually an outdated driver for graphics, network, Wi-Fi, USB or storage.",
        steps: &[
            UPDATE_DRIVERS,
            MAKER_DRIVERS,
            "If it keeps happening, turn off Fast startup: Control Panel > Power Options > Choose what the power buttons do.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xA0,
        name: "INTERNAL_POWER_ERROR",
        title: "Windows' power management hit a serious error",
        what: "The part of Windows that handles sleep, hibernation and power saving hit an error it could not recover from.",
        cause: "Often a driver or the firmware (BIOS/UEFI), sometimes a problem with the hibernation file.",
        steps: &[UPDATE_DRIVERS, FIRMWARE, "If it happens when hibernating, open Command Prompt as administrator and run: powercfg /h off, then: powercfg /h on"],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xA5,
        name: "ACPI_BIOS_ERROR",
        title: "The PC's firmware gave Windows bad power information",
        what: "The PC's firmware (BIOS/UEFI) gave Windows power and device information it could not use.",
        cause: "Usually outdated or faulty firmware, or firmware settings that do not suit this version of Windows.",
        steps: &[FIRMWARE, "Reset the firmware (BIOS/UEFI) settings to their defaults."],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0xBE,
        name: "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
        title: "A driver tried to change memory that is read-only",
        what: "A driver tried to write to memory that Windows had marked as read-only.",
        cause: "A bug in a driver, sometimes faulty memory.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC1,
        name: "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION",
        title: "A driver damaged memory it had been given",
        what: "Windows' extra checking caught a driver writing outside the memory it was given.",
        cause: "A bug in a driver. This check is usually only on when Driver Verifier is turned on.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, "If you turned on Driver Verifier, turn it off again with: verifier /reset (as administrator)."],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC2,
        name: "BAD_POOL_CALLER",
        title: "A driver asked for memory the wrong way",
        what: "A driver or part of Windows made a bad request for memory, so Windows stopped.",
        cause: "Usually a faulty driver. Security software is a common cause.",
        steps: &[UPDATE_DRIVERS, ANTIVIRUS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC4,
        name: "DRIVER_VERIFIER_DETECTED_VIOLATION",
        title: "Windows' driver checking caught a faulty driver",
        what: "Driver Verifier, a Windows tool that watches drivers closely, caught a driver breaking the rules.",
        cause: "A bug in a driver. This only happens when Driver Verifier has been turned on.",
        steps: &[
            "Update or uninstall the driver named in the crash, if one is shown.",
            "When you are done testing, turn Driver Verifier off: open Command Prompt as administrator and run: verifier /reset",
            UPDATE_DRIVERS,
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC5,
        name: "DRIVER_CORRUPTED_EXPOOL",
        title: "A driver damaged memory Windows was using",
        what: "A driver damaged shared memory or used it at the wrong moment.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, ANTIVIRUS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC7,
        name: "TIMER_OR_DPC_INVALID",
        title: "A driver left a timer behind when it unloaded",
        what: "A driver was removed from memory while it still had a timer or task scheduled.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xCA,
        name: "PNP_DETECTED_FATAL_ERROR",
        title: "A serious error happened while setting up a device",
        what: "The part of Windows that sets up plugged-in devices found a serious error.",
        cause: "Usually a faulty driver for a device, sometimes the device itself.",
        steps: &["Unplug devices you added recently and see if it stops.", UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xCE,
        name: "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
        title: "A driver closed without finishing its work",
        what: "A driver was unloaded while it still had work waiting, and that work then crashed.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xD1,
        name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        title: "A driver used memory it should not have",
        what: "A driver tried to reach memory at a moment when that was not allowed, so Windows stopped.",
        cause: "Almost always a faulty or outdated driver, very often for network, Wi-Fi or USB devices.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK],
        address_param: Some(4),
        hardware: false,
    },
    BugCheckInfo {
        code: 0xD3,
        name: "DRIVER_PORTION_MUST_BE_NONPAGED",
        title: "A driver set up its memory wrongly",
        what: "A driver kept part of itself in memory that can be moved to disk, and used it when that was not allowed.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK],
        address_param: Some(4),
        hardware: false,
    },
    BugCheckInfo {
        code: 0xD5,
        name: "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL",
        title: "A driver used memory it had already given back",
        what: "A driver tried to use memory after it had released it.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, ANTIVIRUS],
        address_param: Some(3),
        hardware: false,
    },
    BugCheckInfo {
        code: 0xD6,
        name: "DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION",
        title: "A driver read past the end of its memory",
        what: "A driver tried to use memory just beyond the block it had been given.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK],
        address_param: Some(3),
        hardware: false,
    },
    BugCheckInfo {
        code: 0xE2,
        name: "MANUALLY_INITIATED_CRASH",
        title: "Someone started a test crash on purpose",
        what: "This blue screen was started on purpose, with a special key combination or a debugging tool.",
        cause: "A person or a support tool triggered it to collect information. It is not a fault.",
        steps: &[
            "You can safely ignore this if you or a technician did it on purpose.",
            "If nobody did, check whether a support or debugging tool is installed and remove it if you do not need it.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xE6,
        name: "DRIVER_VERIFIER_DMA_VIOLATION",
        title: "A driver moved data in a way that is not allowed",
        what: "Windows caught a driver making a direct memory transfer in a way that breaks the rules.",
        cause: "A bug in a driver, usually for a device plugged into the PC, such as a dock, graphics or storage device.",
        steps: &[UPDATE_DRIVERS, FIRMWARE, "Unplug docks and external devices to see whether one of them is the cause."],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xEA,
        name: "THREAD_STUCK_IN_DEVICE_DRIVER",
        title: "A device driver got stuck waiting",
        what: "A driver kept waiting on its device, usually the graphics card, and never moved on.",
        cause: "Usually a graphics driver problem, or a graphics card that is overheating or failing.",
        steps: &[GRAPHICS, COOLING, NO_OVERCLOCK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xED,
        name: "UNMOUNTABLE_BOOT_VOLUME",
        title: "Windows could not open the drive it starts from",
        what: "During startup, Windows could not open the drive it is installed on.",
        cause: "Often damage on the drive's file system or a failing drive, sometimes after a sudden power loss.",
        steps: &[
            "Let Windows Automatic Repair run; it starts after two or three failed starts.",
            "From the recovery screen, open Command Prompt and run: chkdsk C: /f",
            "If the drive is old or the problem returns, back up what you can and replace it.",
        ],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0xEF,
        name: "CRITICAL_PROCESS_DIED",
        title: "A vital Windows process stopped",
        what: "A program that Windows cannot run without closed unexpectedly, so Windows had to stop.",
        cause: "Often damaged Windows files, a failing disk, or a driver or security program interfering.",
        steps: &[SFC, CHKDSK, ANTIVIRUS, UPDATE_DRIVERS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xF4,
        name: "CRITICAL_OBJECT_TERMINATION",
        title: "A vital Windows process closed unexpectedly",
        what: "A program Windows depends on ended suddenly, so Windows had to stop.",
        cause: "Most often a disk that cannot be read reliably, or a loose cable. Damaged Windows files are another cause.",
        steps: &[BACKUP, CHKDSK, "On a desktop PC, check that the disk cables are firmly connected.", SFC],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0xF7,
        name: "DRIVER_OVERRAN_STACK_BUFFER",
        title: "A driver wrote past the end of its working space",
        what: "A driver wrote more data than its working space could hold, which Windows treats as dangerous.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, ANTIVIRUS],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xFC,
        name: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
        title: "A driver tried to run code from protected memory",
        what: "A driver tried to run something from memory that is only meant to hold data.",
        cause: "Usually a faulty driver, sometimes faulty memory.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xFE,
        name: "BUGCODE_USB_DRIVER",
        title: "A USB driver hit a serious error",
        what: "The part of Windows that handles USB devices hit an error it could not recover from.",
        cause: "Usually a USB device, hub or dock, or its driver.",
        steps: &["Unplug USB devices, hubs and docks, then add them back one at a time.", UPDATE_DRIVERS, FIRMWARE],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x101,
        name: "CLOCK_WATCHDOG_TIMEOUT",
        title: "A processor core stopped responding",
        what: "One of the processor's cores stopped answering Windows in time.",
        cause: "Most often an overclock or overheating, faulty firmware, or a processor or motherboard problem.",
        steps: &[NO_OVERCLOCK, COOLING, FIRMWARE, UPDATE_DRIVERS],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x109,
        name: "CRITICAL_STRUCTURE_CORRUPTION",
        title: "Windows found its core code had been changed",
        what: "Windows' self-protection found that a protected part of its core had been changed.",
        cause: "Usually a driver that changes Windows in a way it should not, or faulty memory.",
        steps: &[UPDATE_DRIVERS, ANTIVIRUS, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x10D,
        name: "WDF_VIOLATION",
        title: "A device driver broke Windows' driver rules",
        what: "A driver built with Windows' driver toolkit did something that toolkit does not allow.",
        cause: "A bug in a driver, often for a USB device, camera, fingerprint reader or keyboard.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, "Unplug devices you added recently and see whether it stops."],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x10E,
        name: "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
        title: "The graphics system hit a memory error",
        what: "The part of Windows that manages graphics memory found something badly wrong.",
        cause: "Usually a graphics driver problem.",
        steps: &[GRAPHICS, UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x113,
        name: "VIDEO_DXGKRNL_FATAL_ERROR",
        title: "The graphics system hit a serious error",
        what: "The part of Windows that runs the graphics card found a serious error.",
        cause: "Usually a graphics driver problem, sometimes the graphics card itself.",
        steps: &[GRAPHICS, UPDATE_DRIVERS, COOLING],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x116,
        name: "VIDEO_TDR_FAILURE",
        title: "The graphics card stopped responding and could not be reset",
        what: "The graphics card stopped responding. Windows tried to reset it, but the reset failed.",
        cause: "Usually the graphics driver. Overheating, an overclock or a failing graphics card can also cause it.",
        steps: &[GRAPHICS, COOLING, NO_OVERCLOCK, "If it keeps happening with the latest driver, have the graphics card checked."],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x117,
        name: "VIDEO_TDR_TIMEOUT_DETECTED",
        title: "The graphics card stopped responding for a moment",
        what: "The graphics card did not respond in time. Windows recorded it and tried to reset the card.",
        cause: "Usually the graphics driver, sometimes overheating or an overclock.",
        steps: &[GRAPHICS, COOLING, NO_OVERCLOCK],
        address_param: Some(2),
        hardware: false,
    },
    BugCheckInfo {
        code: 0x119,
        name: "VIDEO_SCHEDULER_INTERNAL_ERROR",
        title: "The graphics system hit an error it could not recover from",
        what: "The part of Windows that hands work to the graphics card found a serious error.",
        cause: "Usually a graphics driver problem.",
        steps: &[GRAPHICS, UPDATE_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x124,
        name: "WHEA_UNCORRECTABLE_ERROR",
        title: "The hardware reported an error it could not fix",
        what: "A part of the PC reported a hardware error that could not be corrected, so Windows stopped.",
        cause: "A hardware problem: often overheating, an unstable overclock, the power supply, the processor or memory.",
        steps: &[COOLING, NO_OVERCLOCK, FIRMWARE, MEMORY_TEST, "If it keeps happening, have the PC's hardware checked."],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x12B,
        name: "FAULTY_HARDWARE_CORRUPTED_PAGE",
        title: "Faulty memory damaged data",
        what: "Windows found that data in memory had changed by itself, which points to faulty hardware.",
        cause: "Almost always faulty memory (RAM).",
        steps: &[MEMORY_TEST, "If you recently added memory, remove it or reseat it, then test again.", NO_OVERCLOCK],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x133,
        name: "DPC_WATCHDOG_VIOLATION",
        title: "A driver held up Windows for too long",
        what: "A driver kept the processor busy for too long without letting Windows do anything else.",
        cause: "Usually an outdated driver, very often for storage (SSD), graphics or network. Old SSD firmware is a known cause.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, "Update your SSD's firmware with the tool from the SSD maker's website."],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x139,
        name: "KERNEL_SECURITY_CHECK_FAILURE",
        title: "Windows found damaged data in its core",
        what: "A safety check at the core of Windows found data that had been damaged.",
        cause: "Usually a faulty driver. Sometimes faulty memory or damaged Windows files.",
        steps: &[UPDATE_DRIVERS, MEMORY_TEST, SFC],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x13A,
        name: "KERNEL_MODE_HEAP_CORRUPTION",
        title: "A driver damaged memory Windows was using",
        what: "Windows found that memory used by its core had been damaged.",
        cause: "Usually a faulty driver, often for graphics or audio.",
        steps: &[GRAPHICS, UPDATE_DRIVERS, ROLL_BACK, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x144,
        name: "BUGCODE_USB3_DRIVER",
        title: "A USB 3 driver hit a serious error",
        what: "The part of Windows that handles fast (USB 3) ports hit an error it could not recover from.",
        cause: "Usually a USB device, hub or dock, or the USB controller driver or firmware.",
        steps: &["Unplug USB devices, hubs and docks, then add them back one at a time.", UPDATE_DRIVERS, FIRMWARE],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x14F,
        name: "PDC_WATCHDOG_TIMEOUT",
        title: "A part of Windows took too long during sleep or wake",
        what: "While the PC was going into or coming out of sleep, a part of Windows or a driver did not answer in time.",
        cause: "Usually a driver for network, Wi-Fi, Bluetooth or storage, on PCs with modern standby.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, FIRMWARE],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x154,
        name: "UNEXPECTED_STORE_EXCEPTION",
        title: "Windows' memory compression hit an error",
        what: "Windows keeps some memory compressed or on disk. Reading it back failed in a way it could not handle.",
        cause: "Often a failing disk or storage driver, sometimes faulty memory or security software.",
        steps: &[BACKUP, CHKDSK, UPDATE_DRIVERS, MEMORY_TEST],
        address_param: None,
        hardware: true,
    },
    BugCheckInfo {
        code: 0x162,
        name: "KERNEL_AUTO_BOOST_INVALID_LOCK_RELEASE",
        title: "A driver released a lock it did not hold",
        what: "A driver released a lock that it did not own, which confuses Windows' scheduling.",
        cause: "A bug in a driver, often a wireless or network driver.",
        steps: &[UPDATE_DRIVERS, MAKER_DRIVERS, ROLL_BACK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x18B,
        name: "SECURE_KERNEL_ERROR",
        title: "Windows' protected core hit an error",
        what: "The extra-protected part of Windows that guards sensitive data hit an error it could not recover from.",
        cause: "Often a driver, the firmware, or faulty memory.",
        steps: &[UPDATE_DRIVERS, FIRMWARE, MEMORY_TEST],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x1C7,
        name: "STORE_DATA_STRUCTURE_CORRUPTION",
        title: "Windows found damaged data in its memory store",
        what: "The list Windows keeps of compressed memory was found damaged.",
        cause: "Usually faulty memory or a faulty driver.",
        steps: &[MEMORY_TEST, UPDATE_DRIVERS, NO_OVERCLOCK],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xC000_021A,
        name: "WINLOGON_FATAL_ERROR",
        title: "A key Windows sign-in process stopped",
        what: "A part of Windows that handles signing in and running the session stopped working, so Windows had to stop.",
        cause: "Usually damaged system files, often after a failed update, a disk problem or an incompatible program.",
        steps: &[
            "Let Windows Automatic Repair run; it starts after two or three failed starts.",
            "From the recovery screen, choose Troubleshoot > Advanced options > Uninstall Updates or System Restore.",
            "If Windows starts again, run: sfc /scannow from an administrator Command Prompt.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0xDEAD_DEAD,
        name: "MANUALLY_INITIATED_CRASH1",
        title: "Someone started a test crash on purpose",
        what: "This blue screen was started on purpose, with a key combination or a support tool.",
        cause: "A person or a tool triggered it to collect information. It is not a fault.",
        steps: &[
            "You can safely ignore this if you or a technician did it on purpose.",
            "If nobody did, check whether a support or debugging tool is installed and remove it if you do not need it.",
        ],
        address_param: None,
        hardware: false,
    },
    BugCheckInfo {
        code: 0x1D,
        name: "NO_SPIN_LOCK_AVAILABLE",
        title: "A driver could not get access it was waiting for",
        what: "A driver waited for access to shared data that never became free.",
        cause: "A bug in a driver.",
        steps: &[UPDATE_DRIVERS, ROLL_BACK, ONE_OFF],
        address_param: None,
        hardware: false,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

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

    #[test]
    fn coverage_and_quality() {
        assert!(BUGCHECKS.len() >= 65, "only {} stop codes", BUGCHECKS.len());
        let mut seen = HashSet::new();
        for b in BUGCHECKS {
            assert!(seen.insert(b.code), "duplicate stop code 0x{:X}", b.code);
            assert!(b.code & 0xF000_0000 != 0x1000_0000);
            for t in [b.name, b.title, b.what, b.cause] {
                assert!(!t.trim().is_empty(), "empty text in 0x{:X}", b.code);
            }
            assert!((2..=5).contains(&b.steps.len()), "0x{:X} steps", b.code);
            assert!(b.title.len() <= 70, "long title 0x{:X}", b.code);
            assert!(!b.title.ends_with('.'), "title period 0x{:X}", b.code);
            if let Some(p) = b.address_param {
                assert!((1..=4).contains(&p));
            }
            let mut texts = vec![b.title, b.what, b.cause];
            texts.extend(b.steps.iter().copied());
            for t in &texts {
                assert!(!t.trim().is_empty());
                for p in placeholders(t) {
                    assert!(
                        ALLOWED.contains(&p),
                        "placeholder {{{p}}} in 0x{:X}",
                        b.code
                    );
                }
            }
            let mut plain = vec![b.title, b.what];
            plain.extend(b.steps.iter().copied());
            for t in plain {
                let l = t.to_lowercase();
                for w in BANNED {
                    assert!(!l.contains(w), "jargon {w:?} in 0x{:X}", b.code);
                }
            }
        }
    }

    #[test]
    fn classics_are_present() {
        for code in [
            0x0A,
            0x1A,
            0x1E,
            0x24,
            0x3B,
            0x50,
            0x7A,
            0x7B,
            0x7E,
            0x7F,
            0x9F,
            0xA0,
            0xBE,
            0xC2,
            0xC4,
            0xD1,
            0xEF,
            0xF4,
            0xFC,
            0x101,
            0x109,
            0x113,
            0x116,
            0x117,
            0x119,
            0x124,
            0x133,
            0x139,
            0x13A,
            0x144,
            0x154,
            0x1C7,
            0xC000_021A,
            0xE2,
            0xDEAD_DEAD,
            0x9C,
            0x12B,
            0xEA,
            0xF7,
            0xFE,
            0x10D,
            0x14F,
            0x162,
            0x18B,
            0x19,
            0x4E,
            0x3D,
            0x1,
            0x4A,
            0xCA,
            0xA5,
            0xE6,
            0xED,
            0x77,
            0x8E,
        ] {
            assert!(crate::kb::bugcheck(code).is_some(), "missing 0x{code:X}");
        }
    }

    #[test]
    fn lookups_and_flags() {
        assert_eq!(crate::kb::bugcheck(0x1000_007E).map(|b| b.code), Some(0x7E));
        assert_eq!(crate::kb::bugcheck(0x1000_008E).map(|b| b.code), Some(0x8E));
        assert_eq!(
            crate::kb::bugcheck(0xD1).and_then(|b| b.address_param),
            Some(4)
        );
        assert_eq!(
            crate::kb::bugcheck(0x1E).and_then(|b| b.address_param),
            Some(2)
        );
        assert_eq!(
            crate::kb::bugcheck(0x50).and_then(|b| b.address_param),
            Some(3)
        );
        assert!(crate::kb::bugcheck(0x124).is_some_and(|b| b.hardware));
        assert!(crate::kb::bugcheck(0x9C).is_some_and(|b| b.hardware));
        assert!(crate::kb::bugcheck(0xD1).is_some_and(|b| !b.hardware));
        assert!(crate::kb::bugcheck(0x0BAD_0000).is_none());
    }
}
