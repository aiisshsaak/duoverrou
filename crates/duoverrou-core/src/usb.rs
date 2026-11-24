//! Removable-drive discovery and USB key presence watching.
//!
//! Nothing here is used as a cryptographic identifier: drive letters, labels
//! and serial numbers are display hints only.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde::Serialize;

use crate::crypto::sha256;
use crate::error::Result;
use crate::keyfile::{KeyFile, IDENTITY_LEN, KEY_DIR, KEY_EXT};

#[derive(Debug, Clone, Serialize)]
pub struct RemovableDrive {
    pub root: PathBuf,
    pub label: String,
    /// Vault ids (hex) that have a key file on this drive.
    pub key_files: Vec<String>,
    pub has_backup: Vec<String>,
}

#[cfg(windows)]
fn removable_roots() -> Vec<(PathBuf, String)> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    const DRIVE_REMOVABLE: u32 = 2;
    let mut out = Vec::new();
    // SAFETY: plain Win32 calls with valid, NUL-terminated buffers.
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain([0]).collect();
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_REMOVABLE {
            continue;
        }
        let mut name = [0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                name.as_mut_ptr(),
                name.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        if ok == 0 {
            continue; // no media inserted (e.g. empty card reader)
        }
        let len = name.iter().position(|&c| c == 0).unwrap_or(0);
        let label = String::from_utf16_lossy(&name[..len]);
        out.push((PathBuf::from(format!("{letter}:\\")), label));
    }
    out
}

#[cfg(not(windows))]
fn removable_roots() -> Vec<(PathBuf, String)> {
    // macOS (/Volumes) and Linux (/media, /run/media) enumeration: Phase 2.
    Vec::new()
}

fn scan_dir(root: &Path, ext: &str) -> Vec<String> {
    let dir = root.join(KEY_DIR);
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            (p.extension()?.to_str()? == ext).then(|| p.file_stem()?.to_str().map(String::from))?
        })
        .collect()
}

/// Describe a drive root: which DuoVerrou key files and backups it holds.
pub fn describe_drive(root: PathBuf, label: String) -> RemovableDrive {
    RemovableDrive {
        key_files: scan_dir(&root, KEY_EXT),
        has_backup: scan_dir(&root, crate::keyfile::BACKUP_EXT),
        root,
        label,
    }
}

pub fn list_removable_drives() -> Vec<RemovableDrive> {
    removable_roots().into_iter().map(|(root, label)| describe_drive(root, label)).collect()
}

/// Snapshot of the key file that authorised a session.
#[derive(Clone)]
pub struct KeyPresence {
    path: PathBuf,
    digest: [u8; 32],
}

impl KeyPresence {
    pub fn capture(path: &Path) -> Result<Self> {
        let bytes = zeroize::Zeroizing::new(std::fs::read(path)?);
        KeyFile::decode(&bytes)?;
        Ok(KeyPresence { path: path.to_path_buf(), digest: sha256(&bytes[..IDENTITY_LEN]) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True if the key file is still present, valid, and has the same
    /// identity (the rollback pin is allowed to change).
    pub fn is_intact(&self) -> bool {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                let bytes = zeroize::Zeroizing::new(bytes);
                KeyFile::decode(&bytes).is_ok()
                    && crate::crypto::ct_eq(&sha256(&bytes[..IDENTITY_LEN]), &self.digest)
            }
            Err(_) => false,
        }
    }
}

pub const DEFAULT_POLL: Duration = Duration::from_millis(250);

/// Poll the key file; call `on_removed` once when it disappears or changes.
/// Setting `stop` ends the watcher without calling the callback.
pub fn spawn_removal_watcher<F>(
    presence: KeyPresence,
    interval: Duration,
    stop: Arc<AtomicBool>,
    on_removed: F,
) -> JoinHandle<()>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::spawn(move || loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        // One quick re-check absorbs the instant during which the app itself
        // atomically rewrites the key file to raise its rollback pin.
        if !presence.is_intact() && {
            std::thread::sleep(Duration::from_millis(60));
            !presence.is_intact()
        } {
            if !stop.load(Ordering::SeqCst) {
                on_removed();
            }
            return;
        }
        std::thread::sleep(interval);
    })
}
