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
use crate::error::{IntegrityIssue, Result, VaultError};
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
    // Vault and backup files can come from untrusted places (USB sticks,
    // shared folders): never let their schema run functions (RFC: SQLite
    // "defense against the dark arts").
    conn.execute_batch("PRAGMA trusted_schema = OFF;")?;
    if !read_only {
        conn.execute_batch(
            "PRAGMA secure_delete = ON; PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;",
        )?;
    }
    Ok(conn)
}

/// Exact table definitions. `check_schema` compares stored definitions with
/// these, so a file whose tables carry extra constraints, generated columns
/// or defaults is refused.
const SCHEMA_META: &str = "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL)";
const SCHEMA_RECORDS: &str = "CREATE TABLE records (id BLOB PRIMARY KEY, nonce BLOB NOT NULL, ct BLOB NOT NULL)";
/// Largest encrypted record accepted (entries are a few KiB; generous cap).
pub const MAX_RECORD_BYTES: i64 = 16 * 1024 * 1024;

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(&format!("{SCHEMA_META}; {SCHEMA_RECORDS};"))?;
    Ok(())
}

/// Largest header accepted (a real one is ~1-10 KiB even with 16 slots).
const MAX_HEADER_BYTES: i64 = 1024 * 1024;

/// A DuoVerrou file contains exactly two plain tables. Anything else
/// (triggers, views, extra tables) could run attacker-chosen SQL whenever the
/// vault is written, so such a file is refused before it is used.
fn check_schema(conn: &Connection) -> Result<()> {
    let mut st = conn.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY name").map_err(|_| VaultError::UnsupportedFormat)?;
    let found: Vec<(String, String, Option<String>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|_| VaultError::UnsupportedFormat)?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| VaultError::UnsupportedFormat)?;
    // Same tables, same definitions (whitespace-insensitive), automatic
    // indexes only. Names alone are not enough: a table can carry CHECK
    // constraints or generated columns that block or slow every write.
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let expected: [(&str, &str, Option<&str>); 4] = [
        ("table", "meta", Some(SCHEMA_META)),
        ("index", "sqlite_autoindex_meta_1", None),
        ("index", "sqlite_autoindex_records_1", None),
        ("table", "records", Some(SCHEMA_RECORDS)),
    ];
    let ok = found.len() == expected.len()
        && expected.iter().all(|(t, n, sql)| {
            found.iter().any(|(ft, fname, fsql)| ft == t && fname == n && fsql.as_deref().map(norm) == sql.map(norm))
        });
    if !ok {
        return Err(VaultError::UnsupportedFormat);
    }
    Ok(())
}

fn read_header(conn: &Connection) -> Result<VaultHeader> {
    check_schema(conn)?;
    let len: i64 = conn
        .query_row("SELECT length(v) FROM meta WHERE k = 'header'", [], |r| r.get(0))
        .optional()
        .map_err(|_| VaultError::UnsupportedFormat)?
        .ok_or(VaultError::UnsupportedFormat)?;
    if !(1..=MAX_HEADER_BYTES).contains(&len) {
        return Err(VaultError::UnsupportedFormat);
    }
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
    if pt.len() as i64 > MAX_RECORD_BYTES - 64 {
        return Err(VaultError::PolicyViolation("this item is too large to store"));
    }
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

/// Commitment to the exact set of encrypted records: SHA-256 over every
/// (record id, nonce) pair in id order, excluding the system record. Each
/// write uses a fresh random nonce and the AEAD binds the nonce to its
/// ciphertext, so removing, adding, or swapping in an older version of any
/// record changes this value.
/// Refuse records whose sizes no DuoVerrou build writes, before any of them
/// is loaded into memory (a malicious backup could hold a huge "nonce").
fn check_record_sizes(conn: &Connection) -> Result<()> {
    let bad: i64 = conn.query_row(
        "SELECT count(*) FROM records WHERE length(id) != 16 OR length(nonce) != 24 OR length(ct) < 16 OR length(ct) > ?1",
        params![MAX_RECORD_BYTES],
        |r| r.get(0),
    )?;
    if bad > 0 {
        return Err(VaultError::RecordTampered);
    }
    Ok(())
}

fn records_digest(conn: &Connection) -> Result<String> {
    check_record_sizes(conn)?;
    let mut stmt = conn.prepare("SELECT id, nonce FROM records WHERE id != ?1 ORDER BY id")?;
    let mut buf = CONTENTS_LABEL.to_vec();
    let rows = stmt.query_map(params![SYSTEM_RECORD_ID.as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    for row in rows {
        let (id, nonce) = row?;
        buf.extend_from_slice(&(id.len() as u32).to_be_bytes());
        buf.extend_from_slice(&id);
        buf.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
        buf.extend_from_slice(&nonce);
    }
    Ok(hex::encode(crypto::sha256(&buf)))
}

/// Kind tag of a decrypted record. Records written before kinds existed
/// carry no tag and are logins.
pub const KIND_LOGIN: &str = "login";

fn record_kind(raw: &[u8]) -> Result<String> {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(default)]
        kind: Option<String>,
    }
    let p: Peek = serde_json::from_slice(raw)?;
    Ok(p.kind.unwrap_or_else(|| KIND_LOGIN.to_string()))
}

/// A non-login record as stored: `{"kind": "...", ...item fields}`.
#[derive(Serialize)]
struct Tagged<'a, T: Serialize> {
    kind: &'a str,
    #[serde(flatten)]
    item: &'a T,
}

/// Mark the header as format v2 (see `format::FORMAT_VERSION_V2`).
fn require_version_2(h: &mut VaultHeader) {
    if h.version < FORMAT_VERSION_V2 {
        h.version = FORMAT_VERSION_V2;
    }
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

/// Largest forward jump of the generation accepted from an unauthenticated
/// source (a USB key's rollback pin or a backup file header). A genuine newer
/// copy is ahead by the number of changes made on it; anything beyond this is
/// a forged or corrupted value and would otherwise push the counter towards
/// u64::MAX (overflow) and disable rollback detection.
pub const MAX_GENERATION_JUMP: u64 = 1 << 32;

/// True if `seen` is a believable generation for a copy of a vault that is
/// at `live` here (equal, older, or ahead by a plausible number of changes).
pub fn plausible_generation(live: u64, seen: u64) -> bool {
    seen <= live.saturating_add(MAX_GENERATION_JUMP)
}

fn finalize_header(h: &mut VaultHeader, k_mac: &SecretKey) -> Result<()> {
    h.generation = h.generation.checked_add(1).ok_or(VaultError::PolicyViolation("vault version counter exhausted"))?;
    h.mac = crypto::hmac_sha256(k_mac.as_ref(), &h.mac_input()).to_vec();
    Ok(())
}

/// Drop the oldest revoked slots so the header never exceeds MAX_SLOTS.
/// Revoked slots carry no key material (cleared at revocation); their history
/// stays in the encrypted system record.
fn prune_revoked_slots(h: &mut VaultHeader) {
    while h.slots.len() > MAX_SLOTS {
        match h.slots.iter().position(|s| s.status == SlotStatus::Revoked) {
            Some(i) => {
                h.slots.remove(i);
            }
            None => break,
        }
    }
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
    /// Header generation this record was written with (binds the record set
    /// to the authenticated header).
    #[serde(default)]
    generation: u64,
    /// `records_digest` at that generation. Empty = written by an older build.
    #[serde(default)]
    contents: String,
    /// Backups whose generation falls in (lo, hi] belong to a newer version
    /// the user chose not to use (accepted rollback). They are moved aside,
    /// never overwritten.
    #[serde(default)]
    keep_backups: Option<(u64, u64)>,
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

/// Options for unlocking.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnlockOptions {
    /// Open the vault even though an integrity issue was found. Only set this
    /// after showing the issue to the user and getting explicit consent.
    pub accept_integrity_issue: bool,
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
    /// Fails with `VaultError::Integrity` on rollback or record tampering.
    pub fn unlock_with_usb(&self, key_path: &Path, passphrase: &str) -> Result<Session> {
        self.unlock_with_usb_opts(key_path, passphrase, UnlockOptions::default())
    }

    pub fn unlock_with_usb_opts(&self, key_path: &Path, passphrase: &str, opts: UnlockOptions) -> Result<Session> {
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
            kf.seen_generation,
            opts,
        )
    }

    /// Unlock with the paper recovery code (spec §5.5). No passphrase needed.
    pub fn unlock_with_recovery_code(&self, code: &str) -> Result<Session> {
        self.unlock_with_recovery_code_opts(code, UnlockOptions::default())
    }

    pub fn unlock_with_recovery_code_opts(&self, code: &str, opts: UnlockOptions) -> Result<Session> {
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
        Session::start(&self.path, self.header.clone(), keys, AuthMethod::RecoveryCode { slot_id: slot.slot_id }, 0, opts)
    }
}

/// Flush a file's contents to the storage device.
fn sync_file(path: &Path) -> Result<()> {
    std::fs::OpenOptions::new().read(true).write(true).open(path)?.sync_all()?;
    Ok(())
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
    sync_file(&tmp)?;
    std::fs::rename(&tmp, dest)?;
    LockedVault::open(dest)
}

/// Copy a backup to `staged` and prove it genuine by unlocking it with the
/// user's USB key and passphrase (header MAC, record integrity, rollback pin).
/// A backup's version number is public and can be forged; only a successful
/// unlock shows the copy is really this user's newer vault. On any failure
/// the staged file is removed and nothing else is touched.
pub fn stage_verified_copy_usb(copy: &Path, staged: &Path, key_path: &Path, passphrase: &str) -> Result<()> {
    stage_verified(copy, staged, |lv| lv.unlock_with_usb(key_path, passphrase))
}

/// Same, proving the copy with the paper recovery code.
pub fn stage_verified_copy_recovery(copy: &Path, staged: &Path, code: &str) -> Result<()> {
    stage_verified(copy, staged, |lv| lv.unlock_with_recovery_code(code))
}

fn stage_verified(copy: &Path, staged: &Path, unlock: impl FnOnce(&LockedVault) -> Result<Session>) -> Result<()> {
    let _ = std::fs::remove_file(staged);
    restore_backup(copy, staged)?;
    let r = LockedVault::open(staged).and_then(|lv| unlock(&lv).map(drop));
    if r.is_err() {
        let _ = std::fs::remove_file(staged);
    }
    r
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
    finalize_header(&mut header, &keys.k_mac)?;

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
        system.generation = header.generation;
        system.contents = records_digest(&tx)?;
        put_record(&tx, &header.vault_id, &keys.k_rec, &SYSTEM_RECORD_ID, &Zeroizing::new(serde_json::to_vec(&system)?))?;
        tx.commit()?;
    }
    std::fs::rename(&tmp, opts.path)?;
    let session = Session::start(
        opts.path,
        header,
        keys,
        AuthMethod::Usb { slot_id: master.slot_id, key_path },
        0,
        UnlockOptions::default(),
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
    fn start(path: &Path, header: VaultHeader, keys: Keys, auth: AuthMethod, pin: u64, opts: UnlockOptions) -> Result<Session> {
        let conn = open_conn(path, false, false)?;
        // Re-read and compare: the header we authenticated must be the one on disk.
        let disk = read_header(&conn)?;
        if disk.generation != header.generation || disk.mac != header.mac {
            return Err(VaultError::HeaderTampered);
        }
        check_record_sizes(&conn)?;
        let raw = get_record(&conn, &header.vault_id, &keys.k_rec, &SYSTEM_RECORD_ID)?;
        let system: SystemRecord = serde_json::from_slice(&raw)?;

        // Integrity (anti-rollback) checks, spec §5.7.
        let legacy = system.contents.is_empty();
        let issue = if header.generation < pin {
            Some(IntegrityIssue::Rollback { vault_generation: header.generation, seen_generation: pin })
        } else if legacy && pin > 0 {
            Some(IntegrityIssue::ContentsMismatch)
        } else if !legacy && (system.generation != header.generation || system.contents != records_digest(&conn)?) {
            Some(IntegrityIssue::ContentsMismatch)
        } else {
            None
        };
        if let Some(i) = &issue {
            if !opts.accept_integrity_issue {
                return Err(VaultError::Integrity(i.clone()));
            }
        }

        let mut s = Session { path: path.to_path_buf(), conn, header, keys, auth, system };
        let slot = match &s.auth {
            AuthMethod::Usb { slot_id, .. } | AuthMethod::RecoveryCode { slot_id } => hex::encode(slot_id),
        };
        if let Some(d) = s.system.devices.get_mut(&slot) {
            d.last_used_at = Some(now());
        }
        if issue.is_some() || legacy {
            // Re-baseline: the user accepted what is on disk (or the vault was
            // written by an older build). Jump past every version the key has
            // seen so pins stay monotonic, and remember that backups from that
            // newer branch must be kept aside rather than overwritten.
            s.adopt_as_latest(pin)?;
        } else {
            s.save_system()?;
            s.pin_current_key();
        }
        Ok(s)
    }

    /// Generation of the vault as currently open. Increases on every change.
    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    /// Treat this vault as the latest version even though a newer one
    /// (`seen_generation`) exists elsewhere. Newer backups in the skipped
    /// range are moved aside, not overwritten, by later backup writes.
    pub fn adopt_as_latest(&mut self, seen_generation: u64) -> Result<()> {
        if !plausible_generation(self.header.generation, seen_generation) {
            return Err(VaultError::PolicyViolation(
                "the newer version number reported by a USB key or backup is not believable; that copy is corrupted or forged",
            ));
        }
        let mut header = self.header.clone();
        let mut system = self.system.clone();
        if seen_generation > header.generation {
            let (lo, hi) = system.keep_backups.unwrap_or((header.generation, seen_generation));
            system.keep_backups = Some((lo.min(header.generation), hi.max(seen_generation)));
            header.generation = seen_generation;
        }
        self.commit(header, system, None, |_, _, _| Ok(()))
    }

    /// True if a backup at `generation` must be preserved instead of replaced.
    pub fn must_keep_backup(&self, generation: u64) -> bool {
        generation > self.header.generation
            || self.system.keep_backups.is_some_and(|(lo, hi)| generation > lo && generation <= hi)
    }

    /// Raise the rollback pin on a connected key file of this vault (active
    /// slots only). Returns the key's pin after the call.
    pub fn pin_key(&self, key_path: &Path) -> Result<u64> {
        let kf = KeyFile::read(key_path)?;
        if kf.vault_id != self.header.vault_id {
            return Err(VaultError::KeyFileVaultMismatch);
        }
        if !self.header.slot(&kf.slot_id).is_some_and(|s| s.status == SlotStatus::Active) {
            return Ok(kf.seen_generation);
        }
        KeyFile::raise_pin(key_path, self.header.generation)?;
        Ok(kf.seen_generation.max(self.header.generation))
    }

    /// Best effort: the USB that unlocked this session may already be gone
    /// (the removal watcher then locks anyway).
    fn pin_current_key(&self) {
        if let AuthMethod::Usb { key_path, .. } = &self.auth {
            let _ = KeyFile::raise_pin(key_path, self.header.generation);
        }
    }

    /// Single write path for every change: applies `change` inside one SQLite
    /// transaction, bumps the generation, re-MACs the header and refreshes the
    /// record-set commitment, then raises the pin on the current USB key.
    /// `change` receives (tx, current keys, keys to write with).
    fn commit<F>(&mut self, mut header: VaultHeader, mut system: SystemRecord, new_keys: Option<Keys>, change: F) -> Result<()>
    where
        F: FnOnce(&Connection, &Keys, &Keys) -> Result<()>,
    {
        // IMMEDIATE: take the write lock before reading, so the check below
        // and the write are one atomic step even across processes.
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            // Another session (a second DuoVerrou window, another program)
            // may have changed the vault since this one was unlocked, e.g.
            // rotated the vault key. Writing from stale state would put old
            // key slots back over newer records and make them unreadable.
            let disk = read_header(&tx)?;
            if disk.generation != self.header.generation || disk.mac != self.header.mac {
                return Err(VaultError::ConcurrentModification);
            }
            let keys = new_keys.as_ref().unwrap_or(&self.keys);
            change(&tx, &self.keys, keys)?;
            prune_revoked_slots(&mut header);
            finalize_header(&mut header, &keys.k_mac)?;
            system.generation = header.generation;
            system.contents = records_digest(&tx)?;
            put_record(&tx, &header.vault_id, &keys.k_rec, &SYSTEM_RECORD_ID, &Zeroizing::new(serde_json::to_vec(&system)?))?;
            write_header(&tx, &header)?;
        }
        tx.commit()?;
        if let Some(k) = new_keys {
            self.keys = k;
        }
        self.header = header;
        self.system = system;
        self.pin_current_key();
        Ok(())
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
            // Logins only (subscriptions etc. are separate record kinds).
            entry_count: self.all_entries()?.len(),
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
            .chain(
                // Revoked devices whose slot was pruned from the header.
                self.system
                    .devices
                    .iter()
                    .filter(|(id, d)| d.revoked_at.is_some() && !self.header.slots.iter().any(|s| hex::encode(s.slot_id) == **id))
                    .map(|(id, d)| DeviceView {
                        slot_id: id.clone(),
                        role: d.role,
                        status: SlotStatus::Revoked,
                        label: d.label.clone(),
                        enrolled_at: d.enrolled_at,
                        last_used_at: d.last_used_at,
                        revoked_at: d.revoked_at,
                        is_current: false,
                    }),
            )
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
        let mut system = self.system.clone();
        system.devices.insert(
            hex::encode(kf.slot_id),
            DeviceInfo { label: label.into(), role, enrolled_at: now(), last_used_at: None, revoked_at: None },
        );
        self.commit(header, system, None, |_, _, _| Ok(()))?;
        let _ = self.pin_key(&KeyFile::path_for(usb_root, &self.header.vault_id));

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
        system.last_rotation_at = now();
        self.commit(header, system, Some(new_keys), |tx, old, new| {
            for id in record_ids(tx)? {
                if id == SYSTEM_RECORD_ID {
                    continue;
                }
                let pt = get_record(tx, &vault_id, &old.k_rec, &id)?;
                put_record(tx, &vault_id, &new.k_rec, &id, &pt)?;
            }
            Ok(())
        })
    }

    // ---------------------------------------------------- backups

    /// Write a consistent encrypted copy of the vault to `usb_root`.
    pub fn write_backup(&self, usb_root: &Path) -> Result<PathBuf> {
        let dest = KeyFile::backup_path_for(usb_root, &self.header.vault_id);
        crate::keyfile::refuse_link(dest.parent().unwrap())?;
        std::fs::create_dir_all(dest.parent().unwrap())?;
        crate::keyfile::refuse_link(dest.parent().unwrap())?;
        crate::keyfile::refuse_link(&dest)?;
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
    /// An existing backup that must be kept (newer than this vault, or from a
    /// version the user chose not to use) is renamed to `*.kept-g<N>.dvbackup`
    /// first, never overwritten.
    pub fn write_backup_file(&self, dest: &Path) -> Result<PathBuf> {
        let dest = dest.to_path_buf();
        if let Ok(old) = inspect_backup(&dest) {
            if old.vault_id == hex::encode(self.header.vault_id) && self.must_keep_backup(old.generation) {
                let mut kept = dest.with_extension(format!("kept-g{}.dvbackup", old.generation));
                if kept.exists() {
                    kept = dest.with_extension(format!("kept-g{}-{}.dvbackup", old.generation, now()));
                }
                std::fs::rename(&dest, &kept)?;
            }
        }
        let tmp = dest.with_extension("dvbackup.tmp");
        let _ = std::fs::remove_file(&tmp);
        self.conn.execute("VACUUM INTO ?1", params![tmp.to_string_lossy()])?;
        // Validate and flush the new copy before it replaces the previous one,
        // so a crash or power cut never leaves only a truncated backup.
        LockedVault::open(&tmp)?;
        sync_file(&tmp)?;
        std::fs::rename(&tmp, &dest)?;
        LockedVault::open(&dest)?;
        Ok(dest)
    }

    // ---------------------------------------------------- entries

    fn load_entry(&self, id: &Id) -> Result<Entry> {
        let raw = get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, id)?;
        if record_kind(&raw)? != KIND_LOGIN {
            return Err(VaultError::NotFound);
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    fn store_entry(&mut self, id: &Id, e: &Entry) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(e)?);
        let vid = self.header.vault_id;
        let mut header = self.header.clone();
        if e.data.uses_v2_fields() {
            require_version_2(&mut header);
        }
        self.commit(header, self.system.clone(), None, |tx, _, k| put_record(tx, &vid, &k.k_rec, id, &pt))
    }

    // ---------------------------------------------------- other record kinds (finance.rs)

    fn new_record_id() -> Id {
        loop {
            let id: Id = crypto::random_array();
            if id != SYSTEM_RECORD_ID {
                return id;
            }
        }
    }

    /// Decrypt record `id` and check it is of `kind`.
    fn load_kind(&self, kind: &str, id: &Id) -> Result<Zeroizing<Vec<u8>>> {
        // (kind may be KIND_LOGIN: untagged records are logins.)
        let raw = get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, id)?;
        if record_kind(&raw)? != kind {
            return Err(VaultError::NotFound);
        }
        Ok(raw)
    }

    pub(crate) fn list_items<T: serde::de::DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        let mut out = Vec::new();
        for id in record_ids(&self.conn)? {
            if id == SYSTEM_RECORD_ID {
                continue;
            }
            let raw = get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, &id)?;
            if record_kind(&raw)? == kind {
                out.push(serde_json::from_slice(&raw)?);
            }
        }
        Ok(out)
    }

    pub(crate) fn get_item<T: serde::de::DeserializeOwned>(&self, kind: &str, id: &str) -> Result<T> {
        let raw = self.load_kind(kind, &Self::parse_id(id)?)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Create (`existing` = None) or replace a record of `kind`. `make`
    /// receives the record id (hex) and returns the item to store. Marks the
    /// vault format v2 (older builds cannot read tagged records).
    pub(crate) fn put_item<T: Serialize>(&mut self, kind: &str, existing: Option<&str>, make: impl FnOnce(&str) -> T) -> Result<String> {
        if kind == KIND_LOGIN {
            return Err(VaultError::PolicyViolation("logins are stored through the entry functions"));
        }
        let rid = match existing {
            Some(id) => {
                let rid = Self::parse_id(id)?;
                self.load_kind(kind, &rid)?;
                rid
            }
            None => Self::new_record_id(),
        };
        let id_hex = hex::encode(rid);
        let item = make(&id_hex);
        let pt = Self::encode_item(kind, &item)?;
        let mut header = self.header.clone();
        require_version_2(&mut header);
        let vid = self.header.vault_id;
        self.commit(header, self.system.clone(), None, |tx, _, k| put_record(tx, &vid, &k.k_rec, &rid, &pt))?;
        Ok(id_hex)
    }

    pub(crate) fn delete_item(&mut self, kind: &str, id: &str) -> Result<()> {
        self.delete_and_rewrite(kind, id, Vec::new())
    }

    /// A non-login item as stored: tagged JSON. The item's own fields must
    /// not collide with the record tag, or the record could no longer be
    /// identified (and read back) correctly.
    pub(crate) fn encode_item<T: Serialize>(kind: &str, item: &T) -> Result<Zeroizing<Vec<u8>>> {
        if kind == KIND_LOGIN {
            return Err(VaultError::PolicyViolation("logins are stored through the entry functions"));
        }
        if serde_json::to_value(item)?.get("kind").is_some() {
            return Err(VaultError::PolicyViolation("internal: record field name 'kind' is reserved"));
        }
        Ok(Zeroizing::new(serde_json::to_vec(&Tagged { kind, item })?))
    }

    /// A login as stored (no tag).
    pub(crate) fn encode_entry(e: &Entry) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(serde_json::to_vec(e)?))
    }

    /// Delete record `id` of `kind` and rewrite other existing records
    /// (hex id, stored plaintext) in the same atomic commit, so links to the
    /// deleted record are never left dangling, not even after a crash.
    pub(crate) fn delete_and_rewrite(&mut self, kind: &str, id: &str, rewrites: Vec<(String, Zeroizing<Vec<u8>>)>) -> Result<()> {
        let rid = Self::parse_id(id)?;
        self.load_kind(kind, &rid)?;
        let mut puts = Vec::with_capacity(rewrites.len());
        for (other, pt) in rewrites {
            let oid = Self::parse_id(&other)?;
            if oid == rid {
                return Err(VaultError::PolicyViolation("internal: cannot rewrite the record being deleted"));
            }
            // Only existing records are rewritten, never created here.
            get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, &oid)?;
            puts.push((oid, pt));
        }
        let vid = self.header.vault_id;
        self.commit(self.header.clone(), self.system.clone(), None, |tx, _, k| {
            if tx.execute("DELETE FROM records WHERE id = ?1", params![rid.as_slice()])? == 0 {
                return Err(VaultError::NotFound);
            }
            for (oid, pt) in &puts {
                put_record(tx, &vid, &k.k_rec, oid, pt)?;
            }
            Ok(())
        })
    }

    fn parse_id(id: &str) -> Result<Id> {
        let id: Id = hex::decode(id).ok().and_then(|v| v.try_into().ok()).ok_or(VaultError::NotFound)?;
        if id == SYSTEM_RECORD_ID {
            return Err(VaultError::NotFound);
        }
        Ok(id)
    }

    pub(crate) fn all_entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        for id in record_ids(&self.conn)? {
            if id == SYSTEM_RECORD_ID {
                continue;
            }
            let raw = get_record(&self.conn, &self.header.vault_id, &self.keys.k_rec, &id)?;
            // Other record kinds (subscriptions, payments...) and kinds from
            // future versions are skipped, never misread as logins.
            if record_kind(&raw)? == KIND_LOGIN {
                out.push(serde_json::from_slice(&raw)?);
            }
        }
        Ok(out)
    }

    pub fn add_entry(&mut self, mut input: EntryInput) -> Result<String> {
        self.check_login_fields(&mut input, None)?;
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

    pub fn update_entry(&mut self, id: &str, mut input: EntryInput) -> Result<()> {
        let rid = Self::parse_id(id)?;
        let mut e = self.load_entry(&rid)?;
        self.check_login_fields(&mut input, Some(&e.data))?;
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

    /// Deletes a login. The account-to-subscription link lives on the login
    /// only, so nothing else can be left pointing at it.
    pub fn delete_entry(&mut self, id: &str) -> Result<()> {
        let rid = Self::parse_id(id)?;
        self.delete_and_rewrite(KIND_LOGIN, &hex::encode(rid), Vec::new())
    }

    /// Validate and normalise the format-v2 login fields. `previous` is the
    /// stored version (on update): approval dates of related domains come
    /// from it or from now, never from the caller.
    fn check_login_fields(&self, input: &mut EntryInput, previous: Option<&EntryInput>) -> Result<()> {
        const MAX_TAGS: usize = 50;
        const MAX_TAG_CHARS: usize = 64;
        const MAX_RELATED: usize = 50;
        let too_long = |s: &str, max: usize| s.chars().count() > max;

        input.url = input.url.trim().to_string();
        if too_long(&input.url, 2000) {
            return Err(VaultError::PolicyViolation("the address is too long"));
        }
        input.display_name = input.display_name.trim().to_string();
        if too_long(&input.display_name, 200) {
            return Err(VaultError::PolicyViolation("the display name is too long"));
        }

        let mut tags: Vec<String> = Vec::new();
        for t in input.tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
            if too_long(t, MAX_TAG_CHARS) {
                return Err(VaultError::PolicyViolation("a tag is too long"));
            }
            if !tags.iter().any(|x| x.to_lowercase() == t.to_lowercase()) {
                tags.push(t.to_string());
            }
        }
        if tags.len() > MAX_TAGS {
            return Err(VaultError::PolicyViolation("too many tags"));
        }
        input.tags = tags;

        input.subscription_id = match input.subscription_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(s) => {
                let s = s.to_ascii_lowercase();
                if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(VaultError::PolicyViolation("invalid reference to another item"));
                }
                self.get_subscription(&s).map_err(|_| VaultError::PolicyViolation("that subscription no longer exists"))?;
                Some(s)
            }
        };

        let t = now();
        let mut related: Vec<crate::entry::RelatedDomain> = Vec::new();
        for r in &input.related_domains {
            let d = r.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let valid = !d.is_empty()
                && d.len() <= 253
                && d.split('.').all(|l| {
                    !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                });
            if !valid {
                return Err(VaultError::PolicyViolation("a related site is not a valid host name"));
            }
            if related.iter().any(|x| x.domain == d) {
                continue;
            }
            let approved_at = previous
                .and_then(|p| p.related_domains.iter().find(|x| x.domain == d))
                .map_or(t, |x| x.approved_at);
            related.push(crate::entry::RelatedDomain { domain: d, approved_at });
        }
        if related.len() > MAX_RELATED {
            return Err(VaultError::PolicyViolation("too many related sites"));
        }
        input.related_domains = related;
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
                    display_name: e.data.display_name.clone(),
                    url: e.data.url.clone(),
                    favourite: e.data.favourite,
                    tags: e.data.tags.clone(),
                    subscription_id: e.data.subscription_id.clone(),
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
