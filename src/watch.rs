//! The optional background watcher (`--watch`): a small icon near the clock
//! that tells you when a new serious problem is logged. Off by default; the
//! Settings page turns it on (which also starts it with Windows).
//!
//! It reads the System and Application logs once a minute (read only) and
//! shows a notification for each new red ("needs attention") problem. A
//! click opens EventForge.

use crate::classify::classify;
use crate::model::{Classified, Issue, Severity};
use crate::settings::{self, Settings};
use crate::sys::{self, wide};
use crate::timeutil;
use std::cell::RefCell;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, OpenMutexW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    SYNCHRONIZATION_SYNCHRONIZE,
};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, TrackPopupMenu, TranslateMessage, HMENU,
    IDI_APPLICATION, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WM_TIMER,
    WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
};

const MUTEX: &str = "EventForge.Watch";
const STOP_EVENT: &str = "EventForge.Watch.Stop";
const WM_TRAY: u32 = WM_APP + 1;
const TIMER_TICK: usize = 1;
const MENU_OPEN: usize = 1;
const MENU_OFF: usize = 2;
/// Logs checked for new problems.
const CHANNELS: [&str; 2] = ["System", "Application"];
/// Seconds between checks.
const CHECK_EVERY: u32 = 60;

/// Whether a new issue is worth interrupting the user for.
pub fn worth_notifying(issue: &Issue) -> bool {
    issue.severity == Severity::Critical && issue.kind.card().is_some()
}

/// The notification for a batch of new serious issues: (title, text).
pub fn notification_text(issues: &[&Issue]) -> Option<(String, String)> {
    let first = issues.first()?;
    let title = if issues.len() == 1 {
        first.title.clone()
    } else {
        format!("{} new problems need attention", issues.len())
    };
    let what = first
        .what
        .split_inclusive(". ")
        .next()
        .unwrap_or(&first.what)
        .trim()
        .to_string();
    let text = if issues.len() == 1 {
        format!("{what} Click to see what to do.")
    } else {
        format!("The latest: {}. Click to see what to do.", first.title)
    };
    Some((cut(&title, 63), cut(&text, 255)))
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}

/// Whether a watcher process is running now.
pub fn is_running() -> bool {
    let name = wide(MUTEX);
    // SAFETY: opening (and closing) a named mutex by name.
    unsafe {
        match OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr())) {
            Ok(h) => {
                let _ = CloseHandle(h);
                true
            }
            Err(_) => false,
        }
    }
}

fn signal_stop() {
    let name = wide(STOP_EVENT);
    // SAFETY: opening a named event and setting it.
    unsafe {
        if let Ok(h) = OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

/// Asks a running watcher to exit and waits up to three seconds
/// (`--stop-watch`, used by the uninstaller). The setting is left alone.
pub fn stop() {
    signal_stop();
    for _ in 0..30 {
        if !is_running() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Turns the background watcher on or off: saves the setting, adds or
/// removes the start-with-Windows entry, and starts or stops the watcher
/// process. Not for demo mode.
pub fn set_enabled(on: bool) -> Result<(), String> {
    let dir = settings::default_data_dir();
    let mut s = Settings::load(&dir);
    s.notify = on;
    if on {
        // Only problems from now on are announced.
        s.notified_until = s.notified_until.max(timeutil::now());
    }
    s.save(&dir)
        .map_err(|e| format!("Settings could not be saved: {e}"))?;
    sys::set_startup(sys::RUN_VALUE, on)
        .map_err(|e| format!("The start-with-Windows entry could not be changed: {e}"))?;
    if on {
        // One that was just told to stop may still be there: wait for it.
        if is_running() {
            stop();
        }
        if !is_running() && !sys::spawn_self(&["--watch"]) {
            return Err("The watcher could not be started.".into());
        }
    } else {
        signal_stop();
    }
    Ok(())
}

struct State {
    window: HWND,
    stop: HANDLE,
    since: i64,
    ticks: u32,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static TASKBAR_CREATED: RefCell<u32> = const { RefCell::new(0) };
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|s| s.borrow_mut().as_mut().map(f))
}

fn copy_wide(target: &mut [u16], text: &str) {
    let max = target.len() - 1;
    let mut n = 0;
    for unit in text.encode_utf16().take(max) {
        target[n] = unit;
        n += 1;
    }
    target[n] = 0;
}

fn tray_data(window: HWND) -> NOTIFYICONDATAW {
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    };
    // SAFETY: loading the icon embedded by the build script (resource 1).
    unsafe {
        let module = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        data.hIcon = LoadIconW(HINSTANCE(module.0), PCWSTR(std::ptr::without_provenance(1)))
            .or_else(|_| LoadIconW(HINSTANCE::default(), IDI_APPLICATION))
            .unwrap_or_default();
    }
    copy_wide(
        &mut data.szTip,
        "EventForge is watching for serious problems",
    );
    data
}

fn notify(window: HWND, title: &str, text: &str) {
    let mut data = tray_data(window);
    data.uFlags |= NIF_INFO;
    data.dwInfoFlags = NIIF_WARNING;
    copy_wide(&mut data.szInfoTitle, title);
    copy_wide(&mut data.szInfo, text);
    // SAFETY: the structure is fully initialised and outlives the call.
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}

/// From when on to look for new problems when the watcher starts: where it
/// stopped last time, so that a blue screen recorded while Windows was still
/// starting is announced. Not older than a week, never in the future.
fn start_since(saved: i64, now: i64) -> i64 {
    if saved <= 0 {
        now - 60
    } else {
        saved.clamp(now - 7 * 86_400, now)
    }
}

/// New serious issues logged after `since`, and the newest time seen.
pub fn check(since: i64) -> (Vec<Issue>, i64) {
    let mut newest = since;
    // The current second may still get more events: leave it for the next time.
    let until = timeutil::now() - 2;
    let ignored = Settings::load(&settings::default_data_dir()).ignored;
    let mut out = Vec::new();
    for channel in CHANNELS {
        let Ok(events) = crate::sources::evt::query_since(channel, since, 500) else {
            continue;
        };
        for ev in events.iter().filter(|e| e.time <= until) {
            newest = newest.max(ev.time);
            for c in classify(ev) {
                if let Classified::Issue(issue) = c {
                    if worth_notifying(&issue)
                        && !ignored.contains(&crate::analysis::group_key(&issue))
                    {
                        out.push(*issue);
                    }
                }
            }
        }
    }
    out.sort_by_key(|i| std::cmp::Reverse(i.time));
    crate::analysis::dedupe(&mut out);
    (out, newest)
}

fn tick() {
    let Some((window, stop, since, due)) = with_state(|s| {
        s.ticks += 1;
        let due = s.ticks % (CHECK_EVERY / 2) == 0;
        (s.window, s.stop, s.since, due)
    }) else {
        return;
    };
    // SAFETY: waiting on our own event handle with a zero timeout.
    if unsafe { WaitForSingleObject(stop, 0) } == WAIT_OBJECT_0 {
        // SAFETY: destroying our own window ends the message loop.
        unsafe {
            let _ = DestroyWindow(window);
        }
        return;
    }
    if !due {
        return;
    }
    let (issues, newest) = check(since);
    let refs: Vec<&Issue> = issues.iter().collect();
    if let Some((title, text)) = notification_text(&refs) {
        notify(window, &title, &text);
    }
    with_state(|s| {
        s.since = newest;
    });
    if newest > since {
        let dir = settings::default_data_dir();
        let mut s = Settings::load(&dir);
        s.notified_until = s.notified_until.max(newest);
        let _ = s.save(&dir);
    }
}

unsafe fn menu(window: HWND) {
    let Ok(menu) = CreatePopupMenu() else { return };
    let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, w!("EventForge is watching"));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN, w!("Open EventForge"));
    let _ = AppendMenuW(menu, MF_STRING, MENU_OFF, w!("Turn off notifications"));
    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(window);
    let choice = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        window,
        None,
    );
    let _ = DestroyMenu(menu);
    match choice.0 as usize {
        MENU_OPEN => {
            sys::spawn_self(&[]);
        }
        MENU_OFF => {
            let _ = set_enabled(false);
            let _ = DestroyWindow(window);
        }
        _ => {}
    }
}

unsafe extern "system" fn wnd_proc(
    window: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER => {
            if wparam.0 == TIMER_TICK {
                tick();
            }
            LRESULT(0)
        }
        WM_TRAY => {
            match (lparam.0 & 0xFFFF) as u32 {
                WM_LBUTTONUP | NIN_BALLOONUSERCLICK => {
                    sys::spawn_self(&[]);
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(window),
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let data = tray_data(window);
            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => {
            let created = TASKBAR_CREATED.with(|m| *m.borrow());
            if created != 0 && msg == created {
                // Explorer restarted: put the icon back.
                let data = tray_data(window);
                let _ = Shell_NotifyIconW(NIM_ADD, &data);
                return LRESULT(0);
            }
            DefWindowProcW(window, msg, wparam, lparam)
        }
    }
}

/// Runs the watcher until asked to stop. Returns the process exit code.
pub fn run() -> i32 {
    let Some(_guard) = sys::single_instance(MUTEX) else {
        return 0;
    };
    let dir = settings::default_data_dir();
    let s = Settings::load(&dir);
    if !s.notify {
        // Turned off since this entry was written: remove the leftover.
        let _ = sys::set_startup(sys::RUN_VALUE, false);
        return 0;
    }
    let stop_name = wide(STOP_EVENT);
    // SAFETY: a standard hidden window, tray icon and message loop, all owned
    // by this thread and removed before it returns.
    unsafe {
        let Ok(stop) = CreateEventW(None, true, false, PCWSTR(stop_name.as_ptr())) else {
            return 1;
        };
        let module = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        let class = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: HINSTANCE(module.0),
            lpszClassName: w!("EventForgeWatch"),
            ..Default::default()
        };
        RegisterClassW(&class);
        let Ok(window) = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            w!("EventForgeWatch"),
            w!("EventForge watcher"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            HWND::default(),
            HMENU::default(),
            HINSTANCE(module.0),
            None,
        ) else {
            let _ = CloseHandle(stop);
            return 1;
        };
        TASKBAR_CREATED.with(|m| *m.borrow_mut() = RegisterWindowMessageW(w!("TaskbarCreated")));
        let data = tray_data(window);
        let _ = Shell_NotifyIconW(NIM_ADD, &data);
        STATE.with(|st| {
            *st.borrow_mut() = Some(State {
                window,
                stop,
                since: start_since(s.notified_until, timeutil::now()),
                ticks: 0,
            })
        });
        SetTimer(window, TIMER_TICK, 2000, None);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        STATE.with(|st| *st.borrow_mut() = None);
        let _ = CloseHandle(stop);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Kind, Origin};

    fn issue(kind: Kind, severity: Severity, title: &str) -> Issue {
        Issue {
            kind,
            severity,
            time: 0,
            title: title.into(),
            subject: String::new(),
            what: "Windows stopped to protect itself. More text follows.".into(),
            cause: String::new(),
            steps: vec![],
            code: None,
            code_name: None,
            rule: String::new(),
            tech: vec![],
            raw_message: String::new(),
            raw_xml: String::new(),
            origin: Origin::Reliability,
        }
    }

    #[test]
    fn only_serious_card_problems_notify() {
        assert!(worth_notifying(&issue(
            Kind::BlueScreen,
            Severity::Critical,
            "x"
        )));
        assert!(!worth_notifying(&issue(
            Kind::AppCrash,
            Severity::Warning,
            "x"
        )));
        assert!(!worth_notifying(&issue(
            Kind::Other,
            Severity::Critical,
            "x"
        )));
    }

    #[test]
    fn a_restart_continues_where_the_watcher_stopped() {
        let now = 1_800_000_000;
        // The PC crashed and took ten minutes to come back.
        assert_eq!(start_since(now - 600, now), now - 600);
        assert_eq!(start_since(0, now), now - 60);
        assert_eq!(start_since(now - 90 * 86_400, now), now - 7 * 86_400);
        assert_eq!(start_since(now + 5000, now), now);
    }

    #[test]
    fn notification_wording() {
        let a = issue(
            Kind::BlueScreen,
            Severity::Critical,
            "Blue screen: a driver failed",
        );
        let b = issue(Kind::Disk, Severity::Critical, "A disk has a bad block");
        let (t, x) = notification_text(&[&a]).unwrap();
        assert_eq!(t, "Blue screen: a driver failed");
        assert_eq!(
            x,
            "Windows stopped to protect itself. Click to see what to do."
        );
        let (t, x) = notification_text(&[&a, &b]).unwrap();
        assert_eq!(t, "2 new problems need attention");
        assert!(x.starts_with("The latest: Blue screen"));
        assert!(notification_text(&[]).is_none());
        assert_eq!(cut("abcdef", 4).chars().count(), 4);
    }
}
