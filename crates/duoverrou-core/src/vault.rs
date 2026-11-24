//! Vault lifecycle: create, unlock, enrol, revoke (+VEK rotation), change
//! passphrase, recovery code, backups, entries.
//! Normative description: docs/CRYPTOGRAPHIC_SPECIFICATION.md §5.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, SecretKey};
use crate::entry::{Entry, EntryInput, EntrySummary, PasswordHistoryItem, MAX_HISTORY};
use crate::error::{Result, VaultError};
use crate::format::*;
use crate::generator::{estimate_bits, WEAK_BELOW_BITS};
use crate::keyfile::KeyFile;
use crate::recovery::RecoveryCode;

/// Reserved record id for the encrypted system record.
const SYSTEM_RECORD_ID: Id = [0u8; 16];
pub const MIN_PASSPHRASE_CHARS: usize = 12;

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_new_passphrase(p: &str) -> Result<()> {
    let n = p.chars().count();
    if n < MIN_PASSPHRASE_CHARS {
        return Err(VaultError::WeakPassphrase("use at least 12 characters (4+ random words recommended)"));
    }
    let mut distinct: Vec<char> = p.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 6 {
        return Err(VaultError::WeakPassphrase("too few distinct characters"));
    }
    Ok(())
}

// ------------------------------------------------------------------ storage

fn open_conn(path: &Path, create: bool, read_only: bool) -> Result<Connection> {
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else if create {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    if !read_only {
        conn.execute_batch(
            "PRAGMA secure_delete = ON; PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;",
        )?;
    }
    Ok(conn)
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
         CREATE TABLE records (id BLOB PRIMARY KEY, nonce BLOB NOT NULL, ct BLOB NOT NULL);",
    )?;
    Ok(())
}

fn read_header(conn: &Connection) -> Result<VaultHeader> {
    let raw: Vec<u8> = conn
        .query_row("SELECT v FROM meta WHERE k = 'header'", [], |r| r.get(0))
        .optional()
        .map_err(|_| VaultError::UnsupportedFormat)?
        .ok_or(VaultError::UnsupportedFormat)?;
    let h: VaultHeader = serde_json::from_slice(&raw).map_err(|_| VaultError::UnsupportedFormat)?;
    h.check_format()?;
    Ok(h)
}

fn write_header(conn: &Connection, h: &VaultHeader) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (k, v) VALUES ('header', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        params![serde_json::to_vec(h)?],
    )?;
    Ok(())
}

fn put_record(conn: &Connection, vault_id: &Id, k_rec: &SecretKey, id: &Id, pt: &[u8]) -> Result<()> {
    let sealed = crypto::aead_seal(k_rec, pt, &record_aad(vault_id, id))?;
    conn.execute(
        "INSERT INTO records (id, nonce, ct) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET nonce = excluded.nonce, ct = excluded.ct",
        params![id.as_slice(), sealed.nonce.as_slice(), sealed.ct],
    )?;
    Ok(())
}

pub(crate) fn get_record(conn: &Connection, vault_id: &Id, k_rec: &SecretKey, id: &Id) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, ct): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT nonce, ct FROM records WHERE id = ?1", params![id.as_slice()], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?
        .ok_or(VaultError::NotFound)?;
    crypto::aead_open(k_rec, &nonce, &ct, &record_aad(vault_id, id))
}

fn record_ids(conn: &Connection) -> Result<Vec<Id>> {
    let mut stmt = conn.prepare("SELECT id FROM records")?;
    let ids = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .filter_map(|r| r.ok())
        .filter_map(|v| <Id>::try_from(v.as_slice()).ok())
        .collect();
    Ok(ids)
}

// ------------------------------------------------------------------ keys

struct Keys {
    vek: SecretKey,
    k_rec: SecretKey,
    k_mac: SecretKey,
}

impl Keys {
    fn from_vek(vek: SecretKey) -> Keys {
        let k_rec = crypto::hkdf_sha256(vek.as_ref(), None, INFO_RECORD_KEY);
        let k_mac = crypto::hkdf_sha256(vek.as_ref(), None, INFO_HEADER_MAC);
        Keys { vek, k_rec, k_mac }
    }
}

fn vek_from_plain(pt: &[u8]) -> Result<SecretKey> {
    let arr: [u8; 32] = pt.try_into().map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(arr))
}

fn seal_slot(
    h: &VaultHeader,
    slot_id: Id,
    role: Role,
    pk: &[u8],
    k_pw: Option<&SecretKey>,
    vek: &SecretKey,
) -> Result<Slot> {
    let psk = if role.is_usb() {
        Some(&**k_pw.ok_or(VaultError::Crypto)?)
    } else {
        None
    };
    let env = crypto::hpke_seal(
        pk,
        psk,
        &h.slot_info(&slot_id, role),
        &h.slot_aad(&slot_id, role, pk),
        vek.as_ref(),
    )?;
    Ok(Slot { slot_id, role, status: SlotStatus::Active, pk: pk.to_vec(), enc: env.enc, ct: env.ct })
}

fn finalize_header(h: &mut VaultHeader, k_mac: &SecretKey) {
    h.generation += 1;
    h.mac = crypto::hmac_sha256(k_mac.as_ref(), &h.mac_input()).to_vec();
}

fn verify_header(h: &VaultHeader, k_mac: &SecretKey) -> Result<()> {
    if crypto::hmac_sha256_verify(k_mac.as_ref(), &h.mac_input(), &h.mac) {
        Ok(())
    } else {
        Err(VaultError::HeaderTampered)
    }
}

fn passphrase_check(k_pw: &SecretKey) -> String {
    hex::encode(crypto::hkdf_sha256(k_pw.as_ref(), None, INFO_PW_CHECK).as_ref())
}

// ------------------------------------------------------------------ system record

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub label: String,
    pub role: Role,
    pub enrolled_at: u64,
    pub last_used_at: Option<u64>,
    pub revoked_at: Option<u64>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct SystemRecord {
    created_at: u64,
    kpw_check: String,
    devices: BTreeMap<String, DeviceInfo>,
    recovery_code_created_at: u64,
    last_rotation_at: u64,
}

impl Drop for SystemRecord {
    fn drop(&mut self) {
        self.kpw_check.zeroize();
    }
}

// ------------------------------------------------------------------ public views

#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub slot_id: String,
    pub role: Role,
    pub status: SlotStatus,
    pub label: String,
    pub enrolled_at: u64,
    pub last_used_at: Option<u64>,
    pub revoked_at: Option<u64>,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultInfo {
    pub vault_id: String,
    pub path: PathBuf,
    pub generation: u64,
    pub created_at: u64,
    pub last_rotation_at: u64,
    pub recovery_code_created_at: u64,
    pub kdf_m_kib: u32,
    pub kdf_t: u32,
    pub kdf_p: u32,
    pub unlocked_with: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityReport {
    pub total: usize,
    pub weak: usize,
    pub reused: usize,
    pub expired: usize,
    pub without_totp_critical: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    Usb { slot_id: Id, key_path: PathBuf },
    RecoveryCode { slot_id: Id },
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupInfo {
    pub vault_id: String,
    pub generation: u64,
    pub modified_at: u64,
}

// ------------------------------------------------------------------ locked vault

/// A vault file opened without keys. Only the public header is available.
pub struct LockedVault {
    path: PathBuf,
    header: VaultHeader,
}

impl LockedVault {
    pub fn open(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Err(VaultError::NotFound);
        }
        let conn = open_conn(path, false, true)?;
        let header = read_header(&conn)?;
        Ok(LockedVault { path: path.to_path_buf(), header })
    }

    pub fn vault_id(&self) -> Id {
        self.header.vault_id
    }

    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Unlock with a USB key file + master passphrase (spec §5.1).
    pub fn unlock_with_usb(&self, key_path: &Path, passphrase: &str) -> Result<Session> {
        let kf = KeyFile::read(key_path)?;
        if kf.vault_id != self.header.vault_id {
            return Err(VaultError::KeyFileVaultMismatch);
        }
        let slot = self.header.slot(&kf.slot_id).ok_or(VaultError::SlotNotFound)?;
        if slot.status != SlotStatus::Active {
            return Err(VaultError::SlotRevoked);
        }
        if !slot.role.is_usb() {
            return Err(VaultError::AuthenticationFailed);
        }
        let pk = crypto::x25519_public(&kf.sk)?;
        if !crypto::ct_eq(&pk, &slot.pk) {
            return Err(VaultError::AuthenticationFailed);
        }
        self.header.kdf.validate_for_unlock()?;
        let k_pw = crypto::derive_passphrase_key(passphrase.as_bytes(), &self.header.kdf)?;
        let pt = crypto::hpke_open(
            &kf.sk,
            Some(&k_pw),
            &self.header.slot_info(&slot.slot_id, slot.role),
            &self.header.slot_aad(&slot.slot_id, slot.role, &slot.pk),
            &slot.enc,
            &slot.ct,
        )?;
        let keys = Keys::from_vek(vek_from_plain(&pt)?);
        verify_header(&self.header, &keys.k_mac)?;
        Session::start(
            &self.path,
            self.header.clone(),
            keys,
            AuthMethod::Usb { slot_id: kf.slot_id, key_path: key_path.to_path_buf() },
        )
    }

    /// Unlock with the paper recovery code (spec §5.5). No passphrase needed.
    pub fn unlock_with_recovery_code(&self, code: &str) -> Result<Session> {
        let code = RecoveryCode::parse(code)?;
        let pk = crypto::x25519_public(&code.key)?;
        let slot = self
            .header
            .slots
            .iter()
            .find(|s| s.role == Role::RecoveryCode && crypto::ct_eq(&s.pk, &pk))
            .ok_or(VaultError::AuthenticationFailed)?;
        if slot.status != SlotStatus::Active {
            return Err(VaultError::SlotRevoked);
        }
        let pt = crypto::hpke_open(
            &code.key,
            None,
            &self.header.slot_info(&slot.slot_id, slot.role),
            &self.header.slot_aad(&slot.slot_id, slot.role, &slot.pk),
            &slot.enc,
            &slot.ct,
        )?;
        let keys = Keys::from_vek(vek_from_plain(&pt)?);
        verify_header(&self.header, &keys.k_mac)?;
        Session::start(&self.path, self.header.clone(), keys, AuthMethod::RecoveryCode { slot_id: slot.slot_id })
    }
}

/// Inspect a `.dvbackup` (or any vault file) without unlocking.
pub fn inspect_backup(path: &Path) -> Result<BackupInfo> {
    let v = LockedVault::open(path)?;
    let modified_at = std::fs::metadata(path)?
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(BackupInfo { vault_id: hex::encode(v.vault_id()), generation: v.header.generation, modified_at })
}

/// Copy a backup to `dest` (restore on a clean computer). The copy stays
/// encrypted; it must then be unlocked with a valid slot or recovery code.
pub fn restore_backup(backup: &Path, dest: &Path) -> Result<LockedVault> {
    LockedVault::open(backup)?; // validates format before copying
    if dest.exists() {
        return Err(VaultError::PolicyViolation("a vault already exists at the destination"));
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("restore.tmp");
    std::fs::copy(backup, &tmp)?;
    std::fs::rename(&tmp, dest)?;
    LockedVault::open(dest)
}

// ------------------------------------------------------------------ creation

pub struct CreateOptions<'a> {
    pub path: &'a Path,
    pub passphrase: &'a str,
    pub master_usb_root: &'a Path,
    pub master_label: &'a str,
    pub kdf: KdfPolicy,
}

/// Create a vault, enrol the master USB and generate the recovery code.
/// Returns the unlocked session and the recovery code (show once).
pub fn create_vault(opts: CreateOptions<'_>) -> Result<(Session, RecoveryCode)> {
    validate_new_passphrase(opts.passphrase)?;
    if opts.path.exists() {
        return Err(VaultError::PolicyViolation("a vault already exists at this location"));
    }
    let kdf = opts.kdf.params()?;
    let mut header = VaultHeader {
        format: FORMAT_NAME.into(),
        version: FORMAT_VERSION,
        vault_id: crypto::random_array(),
        generation: 0,
        kdf,
        slots: Vec::new(),
        mac: Vec::new(),
    };
    let keys = Keys::from_vek(crypto::random_key());
    let k_pw = crypto::derive_passphrase_key(opts.passphrase.as_bytes(), &header.kdf)?;

    let master = KeyFile::generate(header.vault_id, Role::Master);
    let key_path = master.write_to_usb(opts.master_usb_root, false)?;
    let master_pk = crypto::x25519_public(&master.sk)?;
    header.slots.push(seal_slot(&header, master.slot_id, Role::Master, &master_pk, Some(&k_pw), &keys.vek)?);

    let code = RecoveryCode::generate();
    let rec_pk = crypto::x25519_public(&code.key)?;
    let rec_id: Id = crypto::random_array();
    header.slots.push(seal_slot(&header, rec_id, Role::RecoveryCode, &rec_pk, None, &keys.vek)?);
    finalize_header(&mut header, &keys.k_mac);

    let t = now();
    let mut system = SystemRecord::default();
    system.created_at = t;
    system.kpw_check = passphrase_check(&k_pw);
    system.recovery_code_created_at = t;
    system.last_rotation_at = t;
    system.devices.insert(
        hex::encode(master.slot_id),
        DeviceInfo { label: opts.master_label.into(), role: Role::Master, enrolled_at: t, last_used_at: Some(t), revoked_at: None },
    );
    system.devices.insert(
        hex::encode(rec_id),
        DeviceInfo { label: "Paper recovery code".into(), role: Role::RecoveryCode, enrolled_at: t, last_used_at: None, revoked_at: None },
    );

    if let Some(parent) = opts.path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = opts.path.with_extension("creating.tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut conn = open_conn(&tmp, true, false)?;
        let tx = conn.transaction()?;
        init_schema(&tx)?;
        write_header(&tx, &header)?;
        put_record(&tx, &header.vault_id, &keys.k_rec, &SYSTEM_RECORD_ID, &Zeroizing::new(serde_json::to_vec(&system)?))?;
        tx.commit()?;
    }
    std::fs::rename(&tmp, opts.path)?;
    let session = Session::start(
        opts.path,
        header,
        keys,
        AuthMethod::Usb { slot_id: master.slot_id, key_path },
    )?;
    Ok((session, code))
}

// ------------------------------------------------------------------ session

/// An unlocked vault. Dropping the session locks it: all key material is
/// zeroized (`Zeroizing`) and the database handle closed.
pub struct Session {
    path: PathBuf,
    conn: Connection,
    header: VaultHeader,
    keys: Keys,
    auth: AuthMethod,
    system: SystemRecord,
}

impl Session {
    fn start(path: &Path, header: VaultHeader, keys: Keys, auth: AuthMethod) -> Result<Session> {
        let conn = open_conn(path, false, false)?;
        // Re-read and compare: the header we authenticated must be the one on disk.
        let disk = read_header(&conn)?;
        if disk.generation != header.generation || disk.mac != header.mac {
            return Err(VaultError::HeaderTampered);
        }
        let raw = get_record(&conn, &header.vault_id, &keys.k_rec, &SYSTEM_RECORD_ID)?;
        let system: SystemRecord = serde_json::from_slice(&raw)?;
        let mut s = Session { path: path.to_path_buf(), conn, header, keys, auth, system };
        let slot = match &s.auth {
            AuthMethod::Usb { slot_id, .. } | AuthMethod::RecoveryCode { slot_id } => hex::encode(slot_id),
        };
        if let Some(d) = s.system.devices.get_mut(&slot) {
            d.last_used_at = Some(now());
        }
        s.save_system()?;
        Ok(s)
    }

    /// Explicit lock (equivalent to drop).
    pub fn lock(self) {}

    pub fn auth(&self) -> &AuthMethod {
        &self.auth
    }

    pub fn vault_id(&self) -> Id {
        self.header.vault_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn save_system(&mut self) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(&self.system)?);
        put_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, &SYSTEM_RECORD_ID, &pt)
    }

    /// Verify the master passphrase against the encrypted check value and
    /// return K_pw. Required before any key-management operation.
    pub fn verify_passphrase(&self, passphrase: &str) -> Result<SecretKey> {
        self.header.kdf.validate_for_unlock()?;
        let k_pw = crypto::derive_passphrase_key(passphrase.as_bytes(), &self.header.kdf)?;
        let check = Zeroizing::new(passphrase_check(&k_pw));
        if crypto::ct_eq(check.as_bytes(), self.system.kpw_check.as_bytes()) {
            Ok(k_pw)
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    pub fn info(&self) -> Result<VaultInfo> {
        Ok(VaultInfo {
            vault_id: hex::encode(self.header.vault_id),
            path: self.path.clone(),
            generation: self.header.generation,
            created_at: self.system.created_at,
            last_rotation_at: self.system.last_rotation_at,
            recovery_code_created_at: self.system.recovery_code_created_at,
            kdf_m_kib: self.header.kdf.m_kib,
            kdf_t: self.header.kdf.t,
            kdf_p: self.header.kdf.p,
            unlocked_with: match &self.auth {
                AuthMethod::Usb { .. } => "usb".into(),
                AuthMethod::RecoveryCode { .. } => "recovery_code".into(),
            },
            entry_count: record_ids(&self.conn)?.len().saturating_sub(1),
        })
    }

    pub fn devices(&self) -> Vec<DeviceView> {
        let current = match &self.auth {
            AuthMethod::Usb { slot_id, .. } | AuthMethod::RecoveryCode { slot_id } => *slot_id,
        };
        self.header
            .slots
            .iter()
            .map(|s| {
                let info = self.system.devices.get(&hex::encode(s.slot_id));
                DeviceView {
                    slot_id: hex::encode(s.slot_id),
                    role: s.role,
                    status: s.status,
                    label: info.map(|i| i.label.clone()).unwrap_or_else(|| "Unnamed device".into()),
                    enrolled_at: info.map(|i| i.enrolled_at).unwrap_or(0),
                    last_used_at: info.and_then(|i| i.last_used_at),
                    revoked_at: info.and_then(|i| i.revoked_at),
                    is_current: s.slot_id == current,
                }
            })
            .collect()
    }

    // ---------------------------------------------------- key management

    /// Enrol a new USB key (spec §5.2 / USB spec §4).
    pub fn enroll_usb(&mut self, passphrase: &str, usb_root: &Path, role: Role, label: &str) -> Result<DeviceView> {
        if !role.is_usb() {
            return Err(VaultError::PolicyViolation("not a USB role"));
        }
        if self.header.slots.iter().filter(|s| s.status == SlotStatus::Active).count() >= MAX_SLOTS {
            return Err(VaultError::PolicyViolation("maximum number of devices reached"));
        }
        let k_pw = self.verify_passphrase(passphrase)?;
        let target = KeyFile::path_for(usb_root, &self.header.vault_id);
        let mut overwrite = false;
        if target.exists() {
            match KeyFile::read(&target) {
                Ok(existing) if self.header.slot(&existing.slot_id).is_some_and(|s| s.status == SlotStatus::Active) => {
                    return Err(VaultError::KeyFileExists);
                }
                _ => overwrite = true, // revoked, orphaned or corrupted key: replace
            }
        }
        let kf = KeyFile::generate(self.header.vault_id, role);
        kf.write_to_usb(usb_root, overwrite)?;
        let pk = crypto::x25519_public(&kf.sk)?;

        let mut header = self.header.clone();
        header.slots.push(seal_slot(&header, kf.slot_id, role, &pk, Some(&k_pw), &self.keys.vek)?);
        finalize_header(&mut header, &self.keys.k_mac);
        let mut system = self.system.clone();
        system.devices.insert(
            hex::encode(kf.slot_id),
            DeviceInfo { label: label.into(), role, enrolled_at: now(), last_used_at: None, revoked_at: None },
        );
        let tx = self.conn.transaction()?;
        write_header(&tx, &header)?;
        put_record(&tx, &header.vault_id, &self.keys.k_rec, &SYSTEM_RECORD_ID, &Zeroizing::new(serde_json::to_vec(&system)?))?;
        tx.commit()?;
        self.header = header;
        self.system = system;

        if role == Role::RecoveryUsb {
            self.write_backup(usb_root)?;
        }
        let id = hex::encode(kf.slot_id);
        Ok(self.devices().into_iter().find(|d| d.slot_id == id).expect("just enrolled"))
    }

    /// Revoke a slot and rotate the VEK (spec §5.3).
    pub fn revoke(&mut self, passphrase: &str, slot_id_hex: &str) -> Result<()> {
        let slot_id: Id = hex::decode(slot_id_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(VaultError::NotFound)?;
        let slot = self.header.slot(&slot_id).ok_or(VaultError::NotFound)?.clone();
        if slot.status != SlotStatus::Active {
            return Err(VaultError::PolicyViolation("device is already revoked"));
        }
        let current = match &self.auth {
            AuthMethod::Usb { slot_id, .. } | AuthMethod::RecoveryCode { slot_id } => *slot_id,
        };
        if slot_id == current {
            return Err(VaultError::PolicyViolation("cannot revoke the device used to unlock this session"));
        }
        let active_usb = |r: &Slot| r.status == SlotStatus::Active && r.role.is_usb() && r.slot_id != slot_id;
        let has_rec = self.header.slots.iter().any(|s| s.status == SlotStatus::Active && s.role == Role::RecoveryCode && s.slot_id != slot_id);
        let has_usb = self.header.slots.iter().any(active_usb);
        if !has_usb && !(slot.role.is_usb() && has_rec) {
            return Err(VaultError::PolicyViolation("this would remove the last way to unlock the vault"));
        }
        if slot.role == Role::RecoveryCode && !has_usb {
            return Err(VaultError::PolicyViolation("enrol a USB key before revoking the recovery code"));
        }
        let k_pw = self.verify_passphrase(passphrase)?;
        let t = now();
        let mut system = self.system.clone();
        if let Some(d) = system.devices.get_mut(slot_id_hex) {
            d.revoked_at = Some(t);
        }
        self.rotate(&k_pw, None, system, |h| {
            if let Some(s) = h.slots.iter_mut().find(|s| s.slot_id == slot_id) {
                s.status = SlotStatus::Revoked;
            }
            Ok(())
        })
    }

    /// Change the master passphrase. From a USB session the current passphrase
    /// is required; from a recovery-code session it is not (forgot-passphrase
    /// flow). Re-seals every USB slot (no USB needed) and rotates the VEK.
    pub fn change_passphrase(&mut self, current: Option<&str>, new: &str, policy: &KdfPolicy) -> Result<()> {
        if matches!(self.auth, AuthMethod::Usb { .. }) {
            self.verify_passphrase(current.ok_or(VaultError::AuthenticationFailed)?)?;
        }
        validate_new_passphrase(new)?;
        let kdf = policy.params()?;
        let k_pw = crypto::derive_passphrase_key(new.as_bytes(), &kdf)?;
        let mut system = self.system.clone();
        system.kpw_check = passphrase_check(&k_pw);
        self.rotate(&k_pw, Some(kdf), system, |_| Ok(()))
    }

    /// Replace the paper recovery code (spec R6). Returns the new code.
    pub fn rotate_recovery_code(&mut self, passphrase: &str) -> Result<RecoveryCode> {
        let k_pw = self.verify_passphrase(passphrase)?;
        let code = RecoveryCode::generate();
        let pk = crypto::x25519_public(&code.key)?;
        let new_id: Id = crypto::random_array();
        let t = now();
        let mut system = self.system.clone();
        for s in self.header.slots.iter().filter(|s| s.role == Role::RecoveryCode && s.status == SlotStatus::Active) {
            if let Some(d) = system.devices.get_mut(&hex::encode(s.slot_id)) {
                d.revoked_at = Some(t);
            }
        }
        system.devices.insert(
            hex::encode(new_id),
            DeviceInfo { label: "Paper recovery code".into(), role: Role::RecoveryCode, enrolled_at: t, last_used_at: None, revoked_at: None },
        );
        system.recovery_code_created_at = t;
        self.rotate(&k_pw, None, system, move |h| {
            for s in h.slots.iter_mut().filter(|s| s.role == Role::RecoveryCode) {
                s.status = SlotStatus::Revoked;
            }
            h.slots.push(Slot { slot_id: new_id, role: Role::RecoveryCode, status: SlotStatus::Active, pk: pk.to_vec(), enc: vec![], ct: vec![] });
            Ok(())
        })?;
        if matches!(self.auth, AuthMethod::RecoveryCode { .. }) {
            self.auth = AuthMethod::RecoveryCode { slot_id: new_id };
        }
        Ok(code)
    }

    /// Core rotation: new VEK, every record re-encrypted, every active slot
    /// re-sealed from its public key, all in one SQLite transaction.
    fn rotate<F>(&mut self, k_pw: &SecretKey, new_kdf: Option<KdfParams>, mut system: SystemRecord, mutate: F) -> Result<()>
    where
        F: FnOnce(&mut VaultHeader) -> Result<()>,
    {
        let new_keys = Keys::from_vek(crypto::random_key());
        let mut header = self.header.clone();
        if let Some(kdf) = new_kdf {
            header.kdf = kdf;
        }
        mutate(&mut header)?;
        let vault_id = header.vault_id;
        let snapshot = header.clone();
        for s in header.slots.iter_mut() {
            if s.status == SlotStatus::Revoked {
                s.pk.clear();
                s.enc.clear();
                s.ct.clear();
                continue;
            }
            let kpw = s.role.is_usb().then_some(k_pw);
            *s = seal_slot(&snapshot, s.slot_id, s.role, &s.pk.clone(), kpw, &new_keys.vek)?;
        }
        finalize_header(&mut header, &new_keys.k_mac);
        system.last_rotation_at = now();

        let tx = self.conn.transaction()?;
        for id in record_ids(&tx)? {
            if id == SYSTEM_RECORD_ID {
                continue;
            }
            let pt = get_record(&tx, &vault_id, &self.keys.k_rec, &id)?;
            put_record(&tx, &vault_id, &new_keys.k_rec, &id, &pt)?;
        }
        put_record(&tx, &vault_id, &new_keys.k_rec, &SYSTEM_RECORD_ID, &Zeroizing::new(serde_json::to_vec(&system)?))?;
        write_header(&tx, &header)?;
        tx.commit()?;
        self.keys = new_keys;
        self.header = header;
        self.system = system;
        Ok(())
    }

    // ---------------------------------------------------- backups

    /// Write a consistent encrypted copy of the vault to `usb_root`.
    pub fn write_backup(&self, usb_root: &Path) -> Result<PathBuf> {
        let dest = KeyFile::backup_path_for(usb_root, &self.header.vault_id);
        std::fs::create_dir_all(dest.parent().unwrap())?;
        self.write_backup_file(&dest)
    }

    /// File name used for backups in ordinary folders (e.g. a OneDrive or
    /// Dropbox folder). Contains only the public vault id.
    pub fn folder_backup_name(vault_id: &Id) -> String {
        format!("DUOVERROU-{}.dvbackup", hex::encode(vault_id))
    }

    /// Write an encrypted backup into an existing folder (cloud sync folder).
    /// The folder must already exist; it is never created implicitly.
    pub fn write_backup_to_folder(&self, folder: &Path) -> Result<PathBuf> {
        if !folder.is_dir() {
            return Err(VaultError::NotFound);
        }
        self.write_backup_file(&folder.join(Self::folder_backup_name(&self.header.vault_id)))
    }

    /// Consistent, ciphertext-only copy written atomically (temp + rename),
    /// then re-opened to validate its header.
    pub fn write_backup_file(&self, dest: &Path) -> Result<PathBuf> {
        let dest = dest.to_path_buf();
        let tmp = dest.with_extension("dvbackup.tmp");
        let _ = std::fs::remove_file(&tmp);
        self.conn.execute("VACUUM INTO ?1", params![tmp.to_string_lossy()])?;
        std::fs::rename(&tmp, &dest)?;
        LockedVault::open(&dest)?;
        Ok(dest)
    }

    // ---------------------------------------------------- entries

    fn load_entry(&self, id: &Id) -> Result<Entry> {
        let raw = get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, id)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn store_entry(&self, id: &Id, e: &Entry) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(e)?);
        put_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, id, &pt)
    }

    fn parse_id(id: &str) -> Result<Id> {
        let id: Id = hex::decode(id).ok().and_then(|v| v.try_into().ok()).ok_or(VaultError::NotFound)?;
        if id == SYSTEM_RECORD_ID {
            return Err(VaultError::NotFound);
        }
        Ok(id)
    }

    fn all_entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        for id in record_ids(&self.conn)? {
            if id != SYSTEM_RECORD_ID {
                out.push(self.load_entry(&id)?);
            }
        }
        Ok(out)
    }

    pub fn add_entry(&mut self, input: EntryInput) -> Result<String> {
        let mut id: Id = crypto::random_array();
        while id == SYSTEM_RECORD_ID {
            id = crypto::random_array();
        }
        let t = now();
        let e = Entry {
            id: hex::encode(id),
            data: input,
            created_at: t,
            modified_at: t,
            password_changed_at: t,
            password_history: Vec::new(),
        };
        self.store_entry(&id, &e)?;
        Ok(e.id.clone())
    }

    pub fn get_entry(&self, id: &str) -> Result<Entry> {
        self.load_entry(&Self::parse_id(id)?)
    }

    pub fn update_entry(&mut self, id: &str, input: EntryInput) -> Result<()> {
        let rid = Self::parse_id(id)?;
        let mut e = self.load_entry(&rid)?;
        let t = now();
        if !crypto::ct_eq(e.data.password.as_bytes(), input.password.as_bytes()) {
            e.password_history.insert(0, PasswordHistoryItem { password: e.data.password.clone(), replaced_at: t });
            e.password_history.truncate(MAX_HISTORY);
            e.password_changed_at = t;
        }
        e.data = input;
        e.modified_at = t;
        self.store_entry(&rid, &e)
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<()> {
        let rid = Self::parse_id(id)?;
        let n = self.conn.execute("DELETE FROM records WHERE id = ?1", params![rid.as_slice()])?;
        if n == 0 {
            return Err(VaultError::NotFound);
        }
        Ok(())
    }

    /// Listing view with weak / reused / expired flags. Passwords are compared
    /// in memory only and never returned.
    pub fn list_entries(&self) -> Result<Vec<EntrySummary>> {
        let entries = self.all_entries()?;
        // Reuse detection compares SHA-256 digests held only in memory.
        let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
        for e in &entries {
            if !e.data.password.is_empty() {
                *counts.entry(crypto::sha256(e.data.password.as_bytes())).or_default() += 1;
            }
        }
        let t = now();
        let mut out: Vec<EntrySummary> = entries
            .iter()
            .map(|e| {
                let bits = estimate_bits(&e.data.password);
                let reused = counts.get(&crypto::sha256(e.data.password.as_bytes())).copied().unwrap_or(0) > 1;
                let expired = e.data.expires_after_days.is_some_and(|d| t.saturating_sub(e.password_changed_at) > u64::from(d) * 86_400);
                EntrySummary {
                    id: e.id.clone(),
                    title: e.data.title.clone(),
                    domain: e.data.domain.clone(),
                    username: e.data.username.clone(),
                    email: e.data.email.clone(),
                    category: e.data.category.clone(),
                    classification: e.data.classification,
                    modified_at: e.modified_at,
                    password_changed_at: e.password_changed_at,
                    has_totp: !e.data.totp_info.is_empty(),
                    strength_bits: bits,
                    weak: !e.data.password.is_empty() && bits < WEAK_BELOW_BITS,
                    reused,
                    expired,
                }
            })
            .collect();
        out.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
        Ok(out)
    }

    pub fn security_report(&self) -> Result<SecurityReport> {
        let list = self.list_entries()?;
        Ok(SecurityReport {
            total: list.len(),
            weak: list.iter().filter(|e| e.weak).count(),
            reused: list.iter().filter(|e| e.reused).count(),
            expired: list.iter().filter(|e| e.expired).count(),
            without_totp_critical: list
                .iter()
                .filter(|e| e.classification == crate::entry::Classification::Critical && !e.has_totp)
                .count(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    pub(crate) use super::get_record;
}

#[cfg(test)]
impl Session {
    pub(crate) fn test_k_rec(&self) -> SecretKey {
        self.keys.k_rec.clone()
    }
}
