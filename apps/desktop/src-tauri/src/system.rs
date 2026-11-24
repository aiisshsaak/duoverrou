//! Background lock triggers: inactivity, OS session lock, sleep/resume.

use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

use crate::state::Shared;

const TICK: Duration = Duration::from_secs(2);
/// A loop iteration taking far longer than TICK means the machine was suspended.
const SLEEP_GAP: Duration = Duration::from_secs(15);

#[cfg(windows)]
fn workstation_locked() -> bool {
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop, DESKTOP_SWITCHDESKTOP};
    // When the workstation is locked (or the secure desktop is shown) the input
    // desktop is Winlogon and cannot be opened by a normal user process.
    // SAFETY: plain Win32 call; the handle is closed immediately.
    unsafe {
        let h = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP);
        if h.is_null() {
            return true;
        }
        CloseDesktop(h);
        false
    }
}

#[cfg(not(windows))]
fn workstation_locked() -> bool {
    false
}

pub fn spawn_monitor(app: AppHandle, shared: Shared) {
    std::thread::spawn(move || {
        let mut last = Instant::now();
        let mut tick: u64 = 0;
        let mut alerted: Option<u64> = None;
        loop {
            tick += 1;
            std::thread::sleep(TICK);
            let now = Instant::now();
            let gap = now.duration_since(last);
            last = now;
            let (unlocked, settings, idle) = {
                let g = shared.lock_inner();
                (g.session.is_some(), g.settings.clone(), g.last_activity.elapsed())
            };
            if !unlocked {
                alerted = None;
                continue;
            }
            if settings.lock_on_sleep && gap > SLEEP_GAP {
                shared.lock_now(Some(&app), "sleep");
            } else if settings.lock_on_os_lock && workstation_locked() {
                shared.lock_now(Some(&app), "os_lock");
            } else if settings.inactivity_minutes > 0
                && idle > Duration::from_secs(u64::from(settings.inactivity_minutes) * 60)
            {
                shared.lock_now(Some(&app), "inactivity");
            } else if tick % 2 == 0 {
                // Every ~4 s: refresh outdated backups on plugged-in USB keys and cloud folders.
                let (n, newer) = crate::backup_sync::auto_sync(&shared);
                if n > 0 {
                    let _ = app.emit("backups-synced", n);
                }
                // Rollback alarm: tell the UI once per newly seen newer version.
                if newer.is_some() && newer != alerted {
                    let _ = app.emit("integrity-alert", newer);
                }
                alerted = newer;
            }
        }
    });
}
