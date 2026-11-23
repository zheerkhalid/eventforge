<div align="center">

<img src="docs/assets/eventforge-icon.png" alt="EventForge logo" width="128" height="128" />

# EventForge

### What went wrong on your PC, in plain language.

A Windows app, written in **Rust**, that reads Windows' own event logs and explains them for people who have never opened Event Viewer.
Crashes, blue screens, unexpected restarts, failed updates, disk and hardware errors: each one with how serious it is, the likely cause and numbered steps to fix it.

<p>
  <img alt="Platform" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows11&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-stable-B7410E?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-3AA0F5?style=for-the-badge" />
  <img alt="EXE size" src="https://img.shields.io/badge/EXE-4.6%20MB-E8466F?style=for-the-badge" />
</p>

<p>
  <img alt="Knowledge base" src="https://img.shields.io/badge/explained-177%20events%20%C2%B7%2072%20stop%20codes-3AA0F5?style=flat-square" />
  <img alt="Read only" src="https://img.shields.io/badge/logs-read%20only-10C98F?style=flat-square" />
  <img alt="Setup and portable" src="https://img.shields.io/badge/setup%20%2B%20portable-no%20runtimes-10C98F?style=flat-square" />
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-10C98F?style=flat-square" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-62%20passing-10C98F?style=flat-square" />
  <img alt="Made by Zheer Khalid" src="https://img.shields.io/badge/made%20by-Zheer%20Khalid-E8466F?style=flat-square" />
</p>

[**Features**](#-features) ·
[**Screenshots**](#%EF%B8%8F-screenshots) ·
[**Download**](#-download) ·
[**What it reads**](#-what-it-reads) ·
[**Build**](#%EF%B8%8F-build-from-source) ·
[**Developer**](#-developer)

<img src="docs/screenshots/home.png" alt="EventForge home" width="900" />

</div>

---

> [!NOTE]
> **First release.** EventForge has been run against the real event logs of one Windows 11 PC without administrator rights: 30 days of the System, Application, Setup and operational logs and the reliability records were read in about 40 seconds and explained, and the self-test passes. Not yet tested on real data: the administrator-only parts (startup and shutdown times, failed sign-in counts and reading crash dump files). Naming the driver from a crash dump has been tested only with synthetic dumps; when the dump's driver list cannot be read safely, EventForge says so instead of guessing. Screenshots come from the demo mode.

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 🩺 Your PC at a glance
- One clear status: "Your PC has been stable this week" or "3 problems need attention"
- A stability score for every day of the last 30 days
- Cards for blue screens, unexpected shutdowns, app crashes and hangs, failed updates, disk warnings, hardware errors, driver problems and slow startups
- A short "what to do first" list

</td>
<td width="50%" valign="top">

### 💬 Every problem explained
- What happened, when, and how serious it is (red, amber or green)
- The likely cause and numbered steps to fix it
- Repeats grouped: "This app crashed 12 times since Monday"
- Technical details (event, IDs, source, raw XML) hidden until you ask
- A button to search the web for the error code (only when you click it)

</td>
</tr>
<tr>
<td valign="top">

### 💥 Blue screens and crashes
- Stop codes from Windows' crash records and from the crash dump files
- Names the driver from a small crash dump when that can be found reliably, and says so when it cannot
- App crashes and "not responding" events, .NET crashes, with the exception code explained
- App reliability: which apps crash most

</td>
<td valign="top">

### 🕒 What happened on my PC
- A day-by-day timeline with filters by kind, severity and app, search and date range
- Startup and shutdown history with durations and how each session ended
- Failed updates with the error code explained, disk and file-system errors, hardware (WHEA) errors, service and driver failures

</td>
</tr>
<tr>
<td valign="top">

### 📋 Copy for support
- An HTML or text report, ready to send to whoever helps you
- User names, the computer name and personal folders masked by default
- `EventForge.exe --summary` and `--export report.html` from the command line

</td>
<td valign="top">

### 🔒 Private and careful
- Only reads the logs: never clears or changes them
- No telemetry, no network requests
- Optional notification near the clock when a new serious problem is logged (off by default)
- Kurdish, Arabic and other right-to-left text in event messages and app names shown properly
- Dark and light themes

</td>
</tr>
</table>

## 🖼️ Screenshots

<table>
<tr>
<td width="50%" align="center"><b>Problems, grouped</b><br><img src="docs/screenshots/problems.png" alt="Problems" /></td>
<td width="50%" align="center"><b>A blue screen, explained</b><br><img src="docs/screenshots/issue.png" alt="Issue" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Technical details on request</b><br><img src="docs/screenshots/issue-tech.png" alt="Technical details" /></td>
<td width="50%" align="center"><b>Timeline</b><br><img src="docs/screenshots/timeline.png" alt="Timeline" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Startup and shutdown history</b><br><img src="docs/screenshots/startup.png" alt="Startups" /></td>
<td width="50%" align="center"><b>App reliability</b><br><img src="docs/screenshots/apps.png" alt="Apps" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Report for support</b><br><img src="docs/screenshots/report.png" alt="Report" /></td>
<td width="50%" align="center"><b>Settings and sources</b><br><img src="docs/screenshots/settings.png" alt="Settings" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>App crashes card</b><br><img src="docs/screenshots/problems-apps.png" alt="App crashes" /></td>
<td width="50%" align="center"><b>Light theme</b><br><img src="docs/screenshots/light-theme.png" alt="Light theme" /></td>
</tr>
</table>

<sub>Screenshots use the built-in demo mode (<code>EventForge.exe --demo</code>) with invented apps, drivers and events.</sub>

## 📥 Download

Get it from the [**latest release**](https://github.com/zheerkhalid/eventforge/releases/latest):

| File | What it is |
|---|---|
| `EventForge-Setup.exe` | Installer with shortcuts and an uninstaller (no administrator rights needed) |
| `EventForge-x.y.z-portable-x64.zip` | Portable: unzip and run |
| `EventForge.exe` | The bare 4.6 MB EXE |

EventForge works without administrator rights. **See more (administrator)** restarts it with administrator rights to also read startup and shutdown times, the crash dump files and the count of failed sign-ins.

## 🔎 What it reads

| Source | What EventForge uses it for | Administrator? |
|---|---|---|
| System log | Blue screens (stop codes), unexpected shutdowns, disk and file-system errors, hardware errors, services, drivers, updates, starts and shutdowns | No |
| Application log | App crashes and hangs, .NET crashes, installer failures | No |
| Setup log and selected operational logs | Update and servicing failures, driver installs, Microsoft Defender detections | No |
| Reliability records | Extra crash and install records, Windows' own stability index | No |
| Diagnostics-Performance log | How long each startup and shutdown took, what slowed it down | Yes |
| `C:\Windows\Minidump` | Stop code, parameters and time from each crash dump, and the driver when it can be found | Yes |
| Security log | Failed sign-ins, as counts only | Yes |

The knowledge base explains 177 event IDs, 72 blue-screen stop codes, 62 Windows Update error codes and 30 app crash codes, all written for this app. Events it does not know are shown as minor items with their source and ID.

Good to know:

- Windows only keeps a limited amount of log history; on a busy PC the oldest days may already be gone.
- Event messages are in the language Windows uses; EventForge's own explanations are in English.
- A crash dump names the faulting driver only for some stop codes; EventForge says when it cannot tell.
- The stability score is EventForge's own (10 = no problems that day, lowered by crashes and errors and slowly recovering), not Windows' Reliability Monitor index.

## 🏗️ Build from source

Requires Rust (stable, MSVC toolchain) on Windows.

```powershell
git clone https://github.com/zheerkhalid/eventforge
cd eventforge
cargo build --release
# -> target\release\EventForge.exe
cargo test
```

| Command | What it does |
|---|---|
| `EventForge.exe --demo` | Invented problems; nothing is read from your PC |
| `EventForge.exe --summary [--days 7]` | Print a plain summary (private details masked) |
| `EventForge.exe --export report.html [--days 30] [--unmasked]` | Write the support report (`.html` or `.txt`) |
| `EventForge.exe --selftest` | Run synthetic events and a synthetic crash dump through the whole pipeline |
| `EventForge.exe --screenshot out.png --view home [--light]` | Render a demo page to a PNG |

The icon is drawn in code at build time. The C runtime is linked statically, so the EXE runs on a clean Windows install.

## 👨‍💻 Developer

<table>
<tr>
<td align="center" width="140">
  <a href="https://zheer.dev">
    <img src="docs/assets/zheer-logo.png" alt="Zheer Khalid logo" width="110" />
  </a>
</td>
<td>

**Designed and developed by [Zheer Khalid](https://zheer.dev)**

🌐 Website: **[zheer.dev](https://zheer.dev)**  
🐙 GitHub: **[@zheerkhalid](https://github.com/zheerkhalid)**  
🧩 All the Forge apps in one place: **[ForgeDock](https://github.com/zheerkhalid/forgedock)**

If EventForge is useful to you, a ⭐ on the repo is appreciated.

</td>
</tr>
</table>

## 📄 License

MIT © 2026 [Zheer Khalid](https://zheer.dev). See [`LICENSE`](LICENSE).

<div align="center">
<sub>Built with 🦀 Rust and ❤️ by <a href="https://zheer.dev">zheer.dev</a></sub>
</div>
