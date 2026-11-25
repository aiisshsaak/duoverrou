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
}

impl Shared {
    pub fn new(data_dir: PathBuf) -> Self {
        let settings = std::fs::read(data_dir.join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Shared {
            inner: Arc::new(Mutex::new(Inner {
                session: None,
                watcher_stop: None,
                last_activity: Instant::now(),
                last_reauth: None,
                settings,
                breaches: None,
            })),
            data_dir,
        }
    }

    pub fn vault_path(&self) -> PathBuf {
        self.data_dir.join("vault.dvdb")
    }

    pub fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        // A poisoned mutex means a panic happened while holding it; recover the
        // data so that locking (dropping the session) still works.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn save_settings(&self, s: &Settings) -> std::io::Result<()> {
        std::fs::write(self.data_dir.join("settings.json"), serde_json::to_vec_pretty(s)?)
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
        if had {
            if let Some(app) = app {
                let _ = app.emit("vault-locked", reason);
            }
        }
    }
}
