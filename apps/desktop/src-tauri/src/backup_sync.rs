//! Automatic encrypted backups.
//!
//! The vault on this PC is the primary copy. Backup targets are:
//!   * enrolled USB keys (backup / recovery roles; the everyday master key
//!     only if the user opts in), refreshed whenever they are plugged in;
//!   * up to 5 user-chosen folders, typically cloud sync folders
//!     (OneDrive, Google Drive, Dropbox, ...).
//!
//! A target is rewritten only when the PC vault is newer than the backup.
//! A backup whose header generation is *higher* than the live vault (e.g. the
//! PC was restored from an older copy) is never overwritten automatically.
//! Every backup is ciphertext only; no keys are written to folders.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;
use duoverrou_core::keyfile::KeyFile;
use duoverrou_core::{inspect_backup, Role, Session, SlotStatus};

use crate::state::{Settings, Shared};

pub const MAX_FOLDERS: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub kind: &'static str, // "usb" | "folder"
    pub label: String,
    pub path: String,
    pub role: Option<Role>,
    /// "up_to_date" | "outdated" | "missing" | "newer_elsewhere" | "unavailable" | "excluded"
    pub state: &'static str,
    pub modified_at: Option<u64>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).ok()?.modified().ok()
}

fn secs(t: Option<SystemTime>) -> Option<u64> {
    t?.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn classify(backup: &Path, vault_mtime: Option<SystemTime>, live_generation: u64) -> (&'static str, Option<u64>) {
    if !backup.exists() {
        return ("missing", None);
    }
    let modified = mtime(backup);
    match inspect_backup(backup) {
        Ok(info) if info.generation > live_generation => ("newer_elsewhere", secs(modified)),
        Ok(_) => match (modified, vault_mtime) {
            (Some(b), Some(v)) if b >= v => ("up_to_date", secs(modified)),
            _ => ("outdated", secs(modified)),
        },
        Err(_) => ("outdated", secs(modified)), // corrupted/unreadable backup: replace it
    }
}

/// USB keys of this vault that are connected right now, with their role.
fn connected_usb_keys(session: &Session) -> Vec<(PathBuf, String, Role)> {
    let devices = session.devices();
    let vid = session.vault_id();
    crate::commands::discovered_drives()
        .into_iter()
        .filter_map(|(d, _)| {
            let kf = KeyFile::read(&KeyFile::path_for(&d.root, &vid)).ok()?;
            let slot = hex_id(&kf.slot_id);
            let dev = devices.iter().find(|x| x.slot_id == slot && x.status == SlotStatus::Active)?;
            Some((d.root.clone(), if d.label.is_empty() { dev.label.clone() } else { format!("{} ({})", dev.label, d.label) }, dev.role))
        })
        .collect()
}

fn hex_id(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn usb_included(role: Role, s: &Settings) -> bool {
    s.auto_backup_usb && (role != Role::Master || s.backup_on_master)
}

/// Compute target states; when `write` is true, refresh every outdated or
/// missing target. Returns the targets and how many were written.
pub fn run(session: &Session, settings: &Settings, vault_path: &Path, write: bool) -> (Vec<Target>, usize) {
    let live_generation = session.info().map(|i| i.generation).unwrap_or(0);
    let vault_mtime = mtime(vault_path);
    let mut out = Vec::new();
    let mut written = 0;

    for (root, label, role) in connected_usb_keys(session) {
        let path = KeyFile::backup_path_for(&root, &session.vault_id());
        let (mut state, mut modified) = classify(&path, vault_mtime, live_generation);
        if !usb_included(role, settings) {
            state = if state == "up_to_date" { state } else { "excluded" };
        } else if write && (state == "outdated" || state == "missing") && session.write_backup(&root).is_ok() {
            written += 1;
            state = "up_to_date";
            modified = secs(mtime(&path));
        }
        out.push(Target { kind: "usb", label, path: root.to_string_lossy().to_string(), role: Some(role), state, modified_at: modified });
    }

    if settings.cloud_backup {
        for folder in &settings.backup_folders {
            let dir = PathBuf::from(folder);
            let label = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| folder.clone());
            if !dir.is_dir() {
                out.push(Target { kind: "folder", label, path: folder.clone(), role: None, state: "unavailable", modified_at: None });
                continue;
            }
            let path = dir.join(Session::folder_backup_name(&session.vault_id()));
            let (mut state, mut modified) = classify(&path, vault_mtime, live_generation);
            if write && (state == "outdated" || state == "missing") && session.write_backup_to_folder(&dir).is_ok() {
                written += 1;
                state = "up_to_date";
                modified = secs(mtime(&path));
            }
            out.push(Target { kind: "folder", label, path: folder.clone(), role: None, state, modified_at: modified });
        }
    }
    (out, written)
}

/// Called periodically by the background monitor while the vault is unlocked.
pub fn auto_sync(sh: &Shared) -> usize {
    let g = sh.lock_inner();
    let Some(session) = g.session.as_ref() else { return 0 };
    if !g.settings.auto_backup_usb && !g.settings.cloud_backup {
        return 0;
    }
    run(session, &g.settings, &sh.vault_path(), true).1
}

#[derive(Serialize)]
pub struct CloudSuggestion {
    pub name: String,
    pub path: String,
}

/// Well-known cloud sync folders that exist on this PC. Only existing
/// folders are suggested; nothing is created.
pub fn suggest_cloud_folders() -> Vec<CloudSuggestion> {
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let mut c: Vec<(String, PathBuf)> = Vec::new();
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(p) = std::env::var(var) {
            c.push(("OneDrive".into(), PathBuf::from(p)));
        }
    }
    c.push(("OneDrive".into(), home.join("OneDrive")));
    c.push(("Dropbox".into(), home.join("Dropbox")));
    c.push(("Google Drive".into(), home.join("Google Drive")));
    c.push(("Google Drive".into(), home.join("My Drive")));
    // Google Drive for desktop mounts as G: by default. Other letters are not
    // probed: touching empty card-reader drives can trigger Windows prompts.
    c.push(("Google Drive".into(), PathBuf::from("G:\\My Drive")));
    c.push(("MEGA".into(), home.join("MEGA")));
    c.push(("MEGA".into(), home.join("Documents").join("MEGA")));
    c.push(("Proton Drive".into(), home.join("Proton Drive")));
    c.push(("iCloud Drive".into(), home.join("iCloudDrive")));
    c.push(("pCloud".into(), PathBuf::from("P:\\")));

    let mut out: Vec<CloudSuggestion> = Vec::new();
    for (name, p) in c {
        if p.as_os_str().is_empty() || !p.is_dir() {
            continue;
        }
        let path = p.to_string_lossy().to_string();
        if !out.iter().any(|s| s.path.eq_ignore_ascii_case(&path)) {
            out.push(CloudSuggestion { name, path });
        }
    }
    out
}
