# Changelog

## 1.2.0

### Added
- **Ignore a problem you already know about.** Open it and press Ignore: it no longer counts on Home and is not announced. The Problems page keeps it under "You ignore 1 problem", where you can undo it.
- **"Installed just before".** A problem now lists the updates and programs that were installed in the three days before it was first seen. The support report lists them too.
- Copying one problem now masks user names, the computer name and personal folders, like the report does (it follows the same setting).

### Fixed
- **A blue screen was never announced.** With notifications on, a crash that Windows recorded while starting, before you signed in, was skipped.
- **One crash counted as two or three.** A blue screen and its "restarted without shutting down" record, a crash of a .NET app logged by both .NET and Windows, a blue screen that was only logged the next morning, and a failed update listed in two places are now one problem each.
- Home said "stable" even when the System or Application log could not be read. It now says that something is missing.
- The report could show part of a user name with a space in it ("John Smith"), a computer name with its domain, and the old name of a renamed PC.
- Turning notifications off and on again could leave them off. Turning them off from the icon near the clock was undone by the next change in Settings. After an update, notifications stayed off until the next sign-in.
- The name of an app in "Program Files (x86)" could be shown as "Program Files".
- An event source with a name in another script could close EventForge.
- The time a shutdown took was shown at the wrong startup.
- `--export` without a file name and `--days` without a number now say what is wrong.

## 1.1.2

### Changed
- Updated dependencies: security fixes (serde_json) and replacements for yanked crate versions (serde, pin-project-lite, owned_ttf_parser). EventForge works exactly as before.

## 1.1.1

### Fixed
- **Crash reports from another PC's shared folder no longer show that PC's name.** Network paths such as `\\OFFICE-PC\ADMIN$\Minidump` are now masked as `\\<computer>\ADMIN$\Minidump` in the support report and the `--crashes` report.
- **A tie between drivers is no longer reported as one driver's fault.** When two drivers are named equally often (for example one crash each), the conclusion now says the crashes point at different drivers and lists them, instead of picking one by alphabetical order.
- **Dump files that could not be read are now mentioned in the crash report** ("1 dump file could not be read"), and on the Crash analysis page when a folder has no readable dumps.
- **Command line:** `--crashes --dumps` with a missing or wrong path, or `--export` with no file name, now stops with an error (exit code 2) instead of quietly analysing this PC or printing the report.
- A damaged bitmap dump header can no longer make EventForge set aside up to 64 MB of memory before finding out the file is too short.

### Tests
- Fuzz-style tests for the dump reader: random bytes, every truncation of small, kernel and bitmap dumps, thousands of mutated dumps, oversized header values, endless and looping driver lists and self-referencing page tables. None may panic, hang or read far more than the file holds.

## 1.1.0

### Added
- **Crash analysis page.** For each blue screen it shows the driver that most likely caused it and how sure that is:
  - **Very likely:** the crash happened inside the driver's own code.
  - **Likely:** the driver was busy in the task that crashed.
  - **Possible:** several drivers were active.
  - **Hardware:** the stop code points at hardware rather than a driver.
- **Deeper reading of crash dumps,** with no debugger, symbols or download needed:
  - small dumps
  - kernel, complete and automatic memory dumps (`MEMORY.DMP`)
  - Windows' live kernel reports, from problems Windows recovered from without a blue screen
- **One conclusion over all crash dumps,** for example "3 of 4 crashes point at …", "the crashes point at hardware" or "each crash looks different".
- **Driver details from this PC:** version, maker, file location, build date, and whether the file is signed (checked offline).
  - About 75 common add-on drivers are explained by name, with how to update each one: graphics, Wi-Fi, network, storage, sound, security software, game anti-cheat, virtual machines and hardware tools.
  - Drivers four or more years old are flagged.
- **The four numbers after a stop code explained in plain words,** for the common stop codes.
- **"Is Windows set to save crash information?"** checks:
  - whether crash dumps are turned on
  - the page file
  - whether Windows would delete the memory dump when disk space is low
  - Fix buttons for two of these, which need administrator rights and your confirmation
- **Open a dump file or a whole folder:** a copy, a USB stick, or another PC's shared folder.
- **Command line:** `EventForge.exe --crashes [--dumps <folder or file>] [--export report.html]` writes the crash report.
- **Crash dump analysis in the support report,** plus a few facts about the PC (Windows version, make and model, processor, memory). Names and serial numbers are never included.
- **Report page: "Edit before sending"** lets you change or remove anything in the text before you copy or save it.

### Changed
- All crash dumps are read, not only those in the chosen period. Only crashes in the period count as problems.
- A blue screen's problem page now names the likely driver with its confidence and says what the driver belongs to.
- When a crash dump and Windows' blue-screen record describe the same crash, the explanation comes from the dump.

### Fixed
- A crash dump named a driver only when the stop code itself pointed into it. Now the stack of the crashing task is used too, so far more crashes get a likely cause.

## 1.0.0

- First release: Windows event logs in plain language. Blue screens, unexpected shutdowns, app crashes and hangs, failed updates, disk and hardware errors, driver and service problems, startup and shutdown history, app reliability, and a support report with private details masked.
