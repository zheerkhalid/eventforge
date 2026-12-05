# Changelog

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
