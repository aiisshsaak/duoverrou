//! USB key file (docs/USB_DEVICE_SPECIFICATION.md §3).
//!
//! The file is ordinary, copyable data. Its SHA-256 checksum detects
//! corruption only; it is NOT an authenticity or anti-cloning mechanism.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{random_key, sha256, SecretKey};
use crate::error::{Result, VaultError};
use crate::format::{Id, Role};

pub const KEY_DIR: &str = "DUOVERROU";
pub const KEY_EXT: &str = "dvkey";
pub const BACKUP_EXT: &str = "dvbackup";
pub const MAGIC: &[u8; 8] = b"DVUSBKEY";
pub const FILE_LEN: usize = 128;
const VERSION: u16 = 1;

pub struct KeyFile {
    pub vault_id: Id,
    pub slot_id: Id,
    pub role: Role,
    pub sk: SecretKey,
    /// Highest vault generation this key has seen ("rollback pin").
    /// Not secret and not authenticated: it only lets the app notice when the
    /// vault file on the PC is older than one this key was used with.
    pub seen_generation: u64,
}

/// Bytes 0..IDENTITY_LEN identify the key (magic, version, role, ids, private
/// key). They never change after enrolment; the rollback pin that follows does.
pub const IDENTITY_LEN: usize = 76;

impl KeyFile {
    pub fn generate(vault_id: Id, role: Role) -> Self {
        KeyFile { vault_id, slot_id: crate::crypto::random_array(), role, sk: random_key(), seen_generation: 0 }
    }

    pub fn encode(&self) -> Zeroizing<[u8; FILE_LEN]> {
        let mut b = Zeroizing::new([0u8; FILE_LEN]);
        b[0..8].copy_from_slice(MAGIC);
        b[8..10].copy_from_slice(&VERSION.to_be_bytes());
        b[10] = self.role.byte();
        b[12..28].copy_from_slice(&self.vault_id);
        b[28..44].copy_from_slice(&self.slot_id);
        b[44..76].copy_from_slice(self.sk.as_ref());
        b[76..84].copy_from_slice(&self.seen_generation.to_be_bytes());
        let sum = sha256(&b[0..96]);
        b[96..128].copy_from_slice(&sum);
        b
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != FILE_LEN {
            return Err(VaultError::InvalidKeyFile("wrong length"));
        }
        if &bytes[0..8] != MAGIC {
            return Err(VaultError::InvalidKeyFile("not a DuoVerrou key file"));
        }
        if u16::from_be_bytes([bytes[8], bytes[9]]) != VERSION {
            return Err(VaultError::InvalidKeyFile("unsupported version"));
        }
        if !crate::crypto::ct_eq(&sha256(&bytes[0..96]), &bytes[96..128]) {
            return Err(VaultError::InvalidKeyFile("checksum mismatch (file corrupted)"));
        }
        if bytes[11] != 0 || bytes[84..96].iter().any(|&x| x != 0) {
            return Err(VaultError::InvalidKeyFile("reserved bytes set"));
        }
        let role = Role::from_byte(bytes[10]).filter(|r| r.is_usb());
        let role = role.ok_or(VaultError::InvalidKeyFile("invalid role"))?;
        let mut sk = Zeroizing::new([0u8; 32]);
        sk.copy_from_slice(&bytes[44..76]);
        Ok(KeyFile {
            vault_id: bytes[12..28].try_into().unwrap(),
            slot_id: bytes[28..44].try_into().unwrap(),
            role,
            sk,
            seen_generation: u64::from_be_bytes(bytes[76..84].try_into().unwrap()),
        })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        if meta.len() != FILE_LEN as u64 {
            return Err(VaultError::InvalidKeyFile("wrong length"));
        }
        let bytes = Zeroizing::new(fs::read(path)?);
        Self::decode(&bytes)
    }

    pub fn path_for(usb_root: &Path, vault_id: &Id) -> PathBuf {
        usb_root.join(KEY_DIR).join(format!("{}.{KEY_EXT}", hex::encode(vault_id)))
    }

    pub fn backup_path_for(usb_root: &Path, vault_id: &Id) -> PathBuf {
        usb_root.join(KEY_DIR).join(format!("{}.{BACKUP_EXT}", hex::encode(vault_id)))
    }

    /// Raise the rollback pin of the key file at `path` to `generation`.
    /// Never lowers it. Rewrites the file atomically; the identity bytes are
    /// unchanged, so the removal watcher does not treat this as a swap.
    /// Returns true if the file was rewritten.
    pub fn raise_pin(path: &Path, generation: u64) -> Result<bool> {
        let mut kf = Self::read(path)?;
        if kf.seen_generation >= generation {
            return Ok(false);
        }
        kf.seen_generation = generation;
        kf.write_at(path)?;
        Ok(true)
    }

    fn write_at(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            refuse_link(dir)?;
        }
        refuse_link(path)?;
        let tmp = path.with_extension("dvkey.tmp");
        // A file or link already sitting at the temporary name (e.g. planted
        // on a malicious stick) is removed, never followed: removing a link
        // deletes the link itself. `create_new` then refuses to reuse any
        // object that reappeared at that name.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(self.encode().as_ref())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        let check = Self::read(path)?;
        if !crate::crypto::ct_eq(check.sk.as_ref(), self.sk.as_ref())
            || check.slot_id != self.slot_id
            || check.seen_generation != self.seen_generation
        {
            return Err(VaultError::InvalidKeyFile("read-back verification failed"));
        }
        Ok(())
    }

    /// Write atomically (temp file, flush to device, rename), then read back
    /// and verify. Does not overwrite an existing key file; the caller decides.
    pub fn write_to_usb(&self, usb_root: &Path, allow_overwrite: bool) -> Result<PathBuf> {
        let path = Self::path_for(usb_root, &self.vault_id);
        if path.exists() && !allow_overwrite {
            return Err(VaultError::KeyFileExists);
        }
        refuse_link(path.parent().unwrap())?;
        fs::create_dir_all(path.parent().unwrap())?;
        self.write_at(&path)?;
        Ok(path)
    }
}

/// Refuse a path that is a symbolic link or junction (if it exists). Key
/// files and USB backups are only ever written to plain files in a plain
/// `DUOVERROU` folder, so a link there can only be a trap pointing elsewhere.
pub fn refuse_link(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || is_reparse_point(&m) => Err(VaultError::LinkRefused),
        _ => Ok(()),
    }
}

#[cfg(windows)]
fn is_reparse_point(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_: &fs::Metadata) -> bool {
    false
}
