//! Automatic encrypted backups.
//!
//! The vault on this PC is the primary copy. Backup targets are:
//!   * enrolled USB keys (backup / recovery roles; the everyday master key
//!     only if the user opts in), refreshed whenever they are plugged in;
//!   * up to 5 user-chosen folders, typically cloud sync folders
//!     (OneDrive, Google Drive, Dropbox, ...).
//!
//! Every change to the vault increases its (authenticated) generation, so
//! targets are compared by generation, not by file time. A target is
//! rewritten only when it is older than the PC vault.
//!
//! Rollback alarm: a backup with a *higher* generation than the PC vault, or
//! a connected USB key whose pin says it has seen a higher generation, means
//! the PC vault may have been replaced by an older copy. Such a target is
//! never overwritten; it is reported as "newer_elsewhere" and the user must
//! choose (use that copy, or keep this one). Every backup is ciphertext only.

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
    /// Generation of the backup file at this target, if readable.
    pub generation: Option<u64>,
    /// USB keys only: highest generation this key has seen (rollback pin).
    pub key_seen: Option<u64>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).ok()?.modified().ok()
}

fn secs(t: Option<SystemTime>) -> Option<u64> {
    t?.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn classify(backup: &Path, live_generation: u64) -> (&'static str, Option<u64>, Option<u64>) {
    if !backup.exists() {
        return ("missing", None, None);
    }
    let modified = secs(mtime(backup));
    match inspect_backup(backup) {
        // A version number no genuine copy can have: forged or corrupted.
        // Treated like an unreadable file (replaced; the old file is kept aside).
        Ok(info) if !duoverrou_core::vault::plausible_generation(live_generation, info.generation) => ("outdated", modified, None),
        Ok(info) if info.generation > live_generation => ("newer_elsewhere", modified, Some(info.generation)),
        Ok(info) if info.generation == live_generation => ("up_to_date", modified, Some(info.generation)),
        Ok(info) => ("outdated", modified, Some(info.generation)),
        Err(_) => ("outdated", modified, None), // corrupted/unreadable backup: replace it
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
pub fn run(session: &Session, settings: &Settings, write: bool) -> (Vec<Target>, usize) {
    let live_generation = session.generation();
    let mut out = Vec::new();
    let mut written = 0;

    for (root, label, role) in connected_usb_keys(session) {
        let key_path = KeyFile::path_for(&root, &session.vault_id());
        // Raise the key's pin (writes only when it is behind); read it otherwise.
        let key_seen = if write { session.pin_key(&key_path).ok() } else { KeyFile::read(&key_path).ok().map(|k| k.seen_generation) };
        let path = KeyFile::backup_path_for(&root, &session.vault_id());
        let (mut state, mut modified, mut generation) = classify(&path, live_generation);
        if key_seen.is_some_and(|g| g > live_generation && duoverrou_core::vault::plausible_generation(live_generation, g)) {
            state = "newer_elsewhere";
        } else if !usb_included(role, settings) {
            state = if state == "up_to_date" || state == "newer_elsewhere" { state } else { "excluded" };
        } else if write && (state == "outdated" || state == "missing") && session.write_backup(&root).is_ok() {
            written += 1;
            state = "up_to_date";
            modified = secs(mtime(&path));
            generation = Some(live_generation);
        }
        out.push(Target { kind: "usb", label, path: root.to_string_lossy().to_string(), role: Some(role), state, modified_at: modified, generation, key_seen });
    }

    if settings.cloud_backup {
        for folder in &settings.backup_folders {
            let dir = PathBuf::from(folder);
            let label = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| folder.clone());
            if !dir.is_dir() {
                out.push(Target { kind: "folder", label, path: folder.clone(), role: None, state: "unavailable", modified_at: None, generation: None, key_seen: None });
                continue;
            }
            let path = dir.join(Session::folder_backup_name(&session.vault_id()));
            let (mut state, mut modified, mut generation) = classify(&path, live_generation);
            if write && (state == "outdated" || state == "missing") && session.write_backup_to_folder(&dir).is_ok() {
                written += 1;
                state = "up_to_date";
                modified = secs(mtime(&path));
                generation = Some(live_generation);
            }
            out.push(Target { kind: "folder", label, path: folder.clone(), role: None, state, modified_at: modified, generation, key_seen: None });
        }
    }
    (out, written)
}

/// Highest generation seen anywhere that is newer than the PC vault.
pub fn newest_elsewhere(targets: &[Target], live_generation: u64) -> Option<u64> {
    targets
        .iter()
        .filter(|t| t.state == "newer_elsewhere")
        .flat_map(|t| [t.generation, t.key_seen])
        .flatten()
        .filter(|g| *g > live_generation && duoverrou_core::vault::plausible_generation(live_generation, *g))
        .max()
}

/// Called periodically by the background monitor while the vault is unlocked.
/// Returns (backups written, newest generation seen elsewhere if the PC vault
/// looks rolled back). Connected keys are always checked and pinned, even
/// when automatic backups are off.
pub fn auto_sync(sh: &Shared) -> (usize, Option<u64>) {
    let g = sh.lock_inner();
    let Some(session) = g.session.as_ref() else { return (0, None) };
    let (targets, written) = run(session, &g.settings, true);
    (written, newest_elsewhere(&targets, session.generation()))
}

#[derive(Serialize)]
pub struct CloudSuggestion {
    pub name: String,
    pub path: String,
    /// "cloud" (a company's sync service) or "p2p" (Syncthing, device-to-device).
    pub kind: &'static str,
    /// Safety hint shown next to the suggestion, if any.
    pub note: Option<String>,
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
            out.push(CloudSuggestion { name, path, kind: "cloud", note: None });
        }
    }
    // Decentralized option: Syncthing folders shared between the user's own devices.
    for f in syncthing_folders() {
        if !out.iter().any(|s| s.path.eq_ignore_ascii_case(&f.path)) {
            out.insert(0, f);
        }
    }
    out
}

// ------------------------------------------------------------------ Syncthing (decentralized)

/// Location of Syncthing's configuration on Windows.
fn syncthing_config_path() -> Option<PathBuf> {
    // Development builds only: test against a fake Syncthing config.
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("DUOVERROU_DEV_SYNCTHING_CONFIG") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let p = PathBuf::from(std::env::var("LOCALAPPDATA").ok()?).join("Syncthing").join("config.xml");
    p.is_file().then_some(p)
}

pub fn syncthing_installed() -> bool {
    syncthing_config_path().is_some()
}

fn xml_attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let start = tag.find(&key)? + key.len();
    let end = tag[start..].find('"')? + start;
    Some(
        tag[start..end]
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

/// Parse `<folder ...>` elements from a Syncthing config.xml into
/// (label, path, type). Read-only: Syncthing's configuration is never changed.
pub fn parse_syncthing_folders(xml: &str, home: &Path) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<folder ") {
        let after = &rest[i..];
        let Some(end) = after.find('>') else { break };
        let tag = &after[..end];
        rest = &after[end..];
        let Some(mut path) = xml_attr(tag, "path") else { continue };
        if let Some(stripped) = path.strip_prefix('~') {
            path = home.join(stripped.trim_start_matches(['/', '\\'])).to_string_lossy().to_string();
        }
        let label = xml_attr(tag, "label").filter(|l| !l.is_empty()).or_else(|| xml_attr(tag, "id")).unwrap_or_default();
        let kind = xml_attr(tag, "type").unwrap_or_else(|| "sendreceive".into());
        out.push((label, path, kind));
    }
    out
}

const SYNCTHING_TIP: &str = "Tip: in Syncthing set this folder to \"Send Only\" on this PC, and to \"Receive Only\" with File Versioning on your other devices, so a mistake or ransomware elsewhere can't delete your backups.";

fn syncthing_folders() -> Vec<CloudSuggestion> {
    let Some(cfg) = syncthing_config_path() else { return Vec::new() };
    let Ok(xml) = std::fs::read_to_string(cfg) else { return Vec::new() };
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    parse_syncthing_folders(&xml, &home)
        .into_iter()
        // A receive-only folder on this PC cannot carry our backups outward.
        .filter(|(_, path, kind)| Path::new(path).is_dir() && kind != "receiveonly" && kind != "receiveencrypted")
        .map(|(label, path, kind)| CloudSuggestion {
            name: format!("Syncthing · {label}"),
            path,
            kind: "p2p",
            note: (kind == "sendreceive").then(|| SYNCTHING_TIP.to_string()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_syncthing_folders;
    use std::path::Path;

    #[test]
    fn parses_syncthing_folders() {
        let xml = r#"<configuration version="37">
  <folder id="abcd-1234" label="Default Folder" path="C:\Users\alex\Sync" type="sendreceive" rescanIntervalS="3600">
    <device id="X"></device>
  </folder>
  <folder id="dv" label="" path="~\DuoVerrou Backups" type="sendonly"></folder>
  <folder id="r" label="Phone &amp; PC" path="D:\Shared" type="receiveonly"></folder>
  <device id="X" name="phone"></device>
</configuration>"#;
        let f = parse_syncthing_folders(xml, Path::new(r"C:\Users\alex"));
        assert_eq!(f.len(), 3);
        assert_eq!(f[0], ("Default Folder".into(), r"C:\Users\alex\Sync".into(), "sendreceive".into()));
        assert_eq!(f[1].0, "dv"); // empty label falls back to the folder id
        assert_eq!(f[1].1, r"C:\Users\alex\DuoVerrou Backups"); // ~ expanded
        assert_eq!(f[2].0, "Phone & PC"); // XML entities decoded
        assert_eq!(f[2].2, "receiveonly");
    }

    #[test]
    fn ignores_garbage() {
        assert!(parse_syncthing_folders("<folder broken", Path::new(r"C:\")).is_empty());
        assert!(parse_syncthing_folders("", Path::new(r"C:\")).is_empty());
        assert!(parse_syncthing_folders(r#"<folder id="x">"#, Path::new(r"C:\")).is_empty());
    }
}
