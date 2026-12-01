//! Process-wide state. The unlocked `Session` lives only here, behind a mutex;
//! the WebView never receives the VEK or any key material.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use duoverrou_core::Session;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 0 disables the inactivity lock.
    pub inactivity_minutes: u32,
    pub lock_on_os_lock: bool,
    pub lock_on_sleep: bool,
    pub reveal_seconds: u32,
    pub reauth_minutes: u32,
    /// Refresh the encrypted backup on enrolled USB keys when plugged in.
    pub auto_backup_usb: bool,
    /// Also keep a backup on the everyday master key (off by default: a
    /// stolen stick carrying key + backup allows offline passphrase guessing).
    pub backup_on_master: bool,
    /// Also back up to the folders below (cloud sync folders).
    pub cloud_backup: bool,
    pub backup_folders: Vec<String>,
    /// Check stored passwords against known data breaches (Have I Been Pwned,
    /// k-anonymity: only 5 hex characters of a SHA-1 hash leave the PC).
    /// Off by default: it is the only feature that contacts the internet.
    pub breach_check: bool,
    /// Device-to-device backup sync through the bundled Syncthing.
    /// Off until the user turns it on (it opens network connections).
    pub p2p_sync: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            inactivity_minutes: 5,
            lock_on_os_lock: true,
            lock_on_sleep: true,
            reveal_seconds: 15,
            reauth_minutes: 5,
            auto_backup_usb: true,
            backup_on_master: false,
            cloud_backup: false,
            backup_folders: Vec::new(),
            breach_check: false,
            p2p_sync: false,
        }
    }
}

pub struct Inner {
    pub session: Option<Session>,
    pub watcher_stop: Option<Arc<AtomicBool>>,
    pub last_activity: Instant,
    pub last_reauth: Option<Instant>,
    pub settings: Settings,
    /// Last leak-check result; in memory only, dropped on lock.
    pub breaches: Option<crate::breach::BreachResults>,
}

#[derive(Clone)]
pub struct Shared {
    pub inner: Arc<Mutex<Inner>>,
    pub data_dir: PathBuf,
    /// The vault selected on the start screen (several vaults may exist).
    current: Arc<Mutex<PathBuf>>,
}

impl Shared {
    pub fn new(data_dir: PathBuf) -> Self {
        let path = data_dir.join("settings.json");
        let settings = match std::fs::read(&path) {
            Err(_) => Settings::default(),
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
                // Unreadable settings: keep the file for inspection instead of
                // silently overwriting it, then fall back to (secure) defaults.
                let _ = std::fs::rename(&path, data_dir.join(format!("settings.unreadable-{}.json", duoverrou_core::vault::now())));
                Settings::default()
            }),
        };
        Shared {
            inner: Arc::new(Mutex::new(Inner {
                session: None,
                watcher_stop: None,
                last_activity: Instant::now(),
                last_reauth: None,
                settings,
                breaches: None,
            })),
            current: Arc::new(Mutex::new(crate::vaults::initial(&data_dir))),
            data_dir,
        }
    }

    /// File of the selected vault.
    pub fn vault_path(&self) -> PathBuf {
        self.current.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_vault_path(&self, p: PathBuf) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    /// True if at least one vault exists on this PC.
    pub fn any_vault(&self) -> bool {
        !crate::vaults::files(&self.data_dir).is_empty()
    }

    pub fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        // A poisoned mutex means a panic happened while holding it; recover the
        // data so that locking (dropping the session) still works.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write atomically (temp file, flush, rename) so a crash never leaves a
    /// half-written file that would silently reset every setting (audit N-08).
    pub fn save_settings(&self, s: &Settings) -> std::io::Result<()> {
        use std::io::Write;
        let tmp = self.data_dir.join("settings.json.tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(s)?)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.data_dir.join("settings.json"))
    }

    /// Drop the session (zeroizing all keys) and notify the UI.
    pub fn lock_now(&self, app: Option<&AppHandle>, reason: &str) {
        let had = {
            let mut g = self.lock_inner();
            if let Some(stop) = g.watcher_stop.take() {
                stop.store(true, Ordering::SeqCst);
            }
            g.last_reauth = None;
            g.breaches = None;
            g.session.take().is_some()
        };
        // Browser: per-site fill approvals, open prompts and pending suggestions go too.
        crate::native::on_lock();
        if had {
            if let Some(app) = app {
                let _ = app.emit("vault-locked", reason);
            }
        }
    }
}
