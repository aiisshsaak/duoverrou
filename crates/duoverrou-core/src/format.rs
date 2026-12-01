//! Versioned on-disk formats and their canonical byte encodings
//! (see docs/CRYPTOGRAPHIC_SPECIFICATION.md §4).

use serde::{Deserialize, Serialize};
use std::time::Instant;

use crate::error::{Result, VaultError};

pub const FORMAT_NAME: &str = "DUOVERROU-VAULT";
/// Version written when a vault is created. Vaults stay at this version
/// until a feature that older builds cannot handle is first used.
pub const FORMAT_VERSION: u32 = 1;
/// Version 2 (D1): adds tagged record kinds (subscriptions, payments, payment
/// methods) and new login fields. Older builds refuse a v2 vault with
/// "unsupported format" instead of misreading it or dropping data on save.
pub const FORMAT_VERSION_V2: u32 = 2;
/// Most slots a header written by DuoVerrou holds (active + recently revoked).
/// Older revoked slots are pruned on every write (they hold no key material).
pub const MAX_SLOTS: usize = 16;
/// Most slots accepted when *reading* a header. Larger than MAX_SLOTS so that
/// vaults written before revoked-slot pruning (which could exceed 16 slots
/// and then refused to open) can still be opened and repaired.
pub const MAX_HEADER_SLOTS_READ: usize = 256;

pub const INFO_SLOT: &[u8] = b"DUOVERROU/v1/slot";
pub const AAD_SLOT: &[u8] = b"DUOVERROU/v1/slot-aad";
pub const AAD_RECORD: &[u8] = b"DUOVERROU/v1/record";
pub const HDR_MAC_LABEL: &[u8] = b"DUOVERROU/v1/header";
pub const INFO_RECORD_KEY: &[u8] = b"DUOVERROU/v1/record-key";
pub const INFO_HEADER_MAC: &[u8] = b"DUOVERROU/v1/header-mac";
pub const INFO_PW_CHECK: &[u8] = b"DUOVERROU/v1/passphrase-check";
/// Domain label of the record-set commitment kept in the system record.
pub const CONTENTS_LABEL: &[u8] = b"DUOVERROU/v1/contents";

pub type Id = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Master,
    Backup,
    RecoveryUsb,
    RecoveryCode,
}

impl Role {
    pub fn byte(self) -> u8 {
        match self {
            Role::Master => 1,
            Role::Backup => 2,
            Role::RecoveryUsb => 3,
            Role::RecoveryCode => 4,
        }
    }
    pub fn from_byte(b: u8) -> Option<Role> {
        Some(match b {
            1 => Role::Master,
            2 => Role::Backup,
            3 => Role::RecoveryUsb,
            4 => Role::RecoveryCode,
            _ => return None,
        })
    }
    pub fn is_usb(self) -> bool {
        !matches!(self, Role::RecoveryCode)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotStatus {
    Active,
    Revoked,
}

impl SlotStatus {
    fn byte(self) -> u8 {
        match self {
            SlotStatus::Active => 1,
            SlotStatus::Revoked => 2,
        }
    }
}

mod hexser {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    pub fn ser<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn de_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(D::Error::custom)
    }
    pub fn de_id<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        de_vec(d)?.try_into().map_err(|_| D::Error::custom("expected 16 bytes"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,
    pub v: u32,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub salt: Vec<u8>,
}

/// Hard ceiling enforced on unlock, to stop a malicious header (for example a
/// poisoned backup) from forcing absurd memory/time use. DuoVerrou itself
/// never creates more than 512 MiB / t = 32 (KdfPolicy::production), so these
/// leave 2x headroom on memory without accepting multi-GiB requests.
pub const MAX_M_KIB: u32 = 1024 * 1024;
pub const MAX_T: u32 = 32;
pub const MAX_P: u32 = 16;
/// RFC 9106 second recommended option floor (64 MiB).
pub const PRODUCTION_FLOOR_M_KIB: u32 = 64 * 1024;

impl KdfParams {
    pub fn validate_for_unlock(&self) -> Result<()> {
        if self.alg != "argon2id"
            || self.v != 0x13
            || self.salt.len() != 16
            || self.m_kib == 0
            || self.m_kib > MAX_M_KIB
            || self.t == 0
            || self.t > MAX_T
            || self.p == 0
            || self.p > MAX_P
        {
            return Err(VaultError::KdfParamsOutOfRange);
        }
        Ok(())
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(40);
        b.extend_from_slice(b"argon2id");
        b.extend_from_slice(&self.v.to_be_bytes());
        b.extend_from_slice(&self.m_kib.to_be_bytes());
        b.extend_from_slice(&self.t.to_be_bytes());
        b.extend_from_slice(&self.p.to_be_bytes());
        b.extend_from_slice(&self.salt);
        b
    }
}

/// How Argon2id parameters are chosen when a vault is created or the
/// passphrase changes.
#[derive(Debug, Clone)]
pub struct KdfPolicy {
    pub m_kib: u32,
    pub p: u32,
    pub min_t: u32,
    pub max_t: u32,
    pub target_ms: u128,
    insecure: bool,
}

impl KdfPolicy {
    /// Production default: 512 MiB, p=4, t calibrated to >= 1 s (3 <= t <= 32).
    /// Benchmarks and rationale: docs/SECURITY_DECISION_LOG.md D-004.
    pub fn production() -> Self {
        KdfPolicy { m_kib: 512 * 1024, p: 4, min_t: 3, max_t: 32, target_ms: 1000, insecure: false }
    }

    /// Low-memory fallback, still at/above the RFC 9106 floor.
    pub fn production_low_memory() -> Self {
        KdfPolicy { m_kib: 256 * 1024, ..Self::production() }
    }

    /// Fast parameters for unit tests only. Not compiled into release code.
    #[cfg(test)]
    pub fn insecure_for_tests() -> Self {
        KdfPolicy { m_kib: 64, p: 1, min_t: 1, max_t: 1, target_ms: 0, insecure: true }
    }

    /// Produce parameters with a fresh salt, calibrating `t` on this machine.
    pub fn params(&self) -> Result<KdfParams> {
        if !self.insecure && self.m_kib < PRODUCTION_FLOOR_M_KIB {
            return Err(VaultError::PolicyViolation("Argon2id memory below production floor"));
        }
        let mut params = KdfParams {
            alg: "argon2id".into(),
            v: 0x13,
            m_kib: self.m_kib,
            t: self.min_t,
            p: self.p,
            salt: crate::crypto::random_array::<16>().to_vec(),
        };
        if self.target_ms > 0 {
            let start = Instant::now();
            crate::crypto::derive_passphrase_key(b"calibration", &params)?;
            let ms = start.elapsed().as_millis().max(1);
            if ms < self.target_ms {
                let scaled = (u128::from(params.t) * self.target_ms).div_ceil(ms);
                params.t = (scaled as u32).clamp(self.min_t, self.max_t);
            }
        }
        params.validate_for_unlock()?;
        Ok(params)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Slot {
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_id")]
    pub slot_id: Id,
    pub role: Role,
    pub status: SlotStatus,
    #[serde(default, serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub pk: Vec<u8>,
    #[serde(default, serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub enc: Vec<u8>,
    #[serde(default, serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub format: String,
    pub version: u32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_id")]
    pub vault_id: Id,
    pub generation: u64,
    pub kdf: KdfParams,
    pub slots: Vec<Slot>,
    #[serde(default, serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub mac: Vec<u8>,
}

fn push_lv(b: &mut Vec<u8>, v: &[u8]) {
    b.extend_from_slice(&(v.len() as u32).to_be_bytes());
    b.extend_from_slice(v);
}

impl VaultHeader {
    pub fn check_format(&self) -> Result<()> {
        let active = self.slots.iter().filter(|s| s.status == SlotStatus::Active).count();
        if self.format != FORMAT_NAME
            || !(FORMAT_VERSION..=FORMAT_VERSION_V2).contains(&self.version)
            || self.slots.len() > MAX_HEADER_SLOTS_READ
            || active > MAX_SLOTS
        {
            return Err(VaultError::UnsupportedFormat);
        }
        Ok(())
    }

    /// HPKE `info` for a slot.
    pub fn slot_info(&self, slot_id: &Id, role: Role) -> Vec<u8> {
        let mut b = INFO_SLOT.to_vec();
        b.extend_from_slice(&self.vault_id);
        b.extend_from_slice(slot_id);
        b.push(role.byte());
        b
    }

    /// HPKE `aad` (canonical slot descriptor). Passphrase slots also bind KDF params.
    pub fn slot_aad(&self, slot_id: &Id, role: Role, pk: &[u8]) -> Vec<u8> {
        let mut b = AAD_SLOT.to_vec();
        b.extend_from_slice(&self.vault_id);
        b.extend_from_slice(slot_id);
        b.push(role.byte());
        b.extend_from_slice(pk);
        if role.is_usb() {
            b.extend_from_slice(&self.kdf.canonical());
        }
        b
    }

    /// Canonical bytes covered by the header MAC.
    pub fn mac_input(&self) -> Vec<u8> {
        let mut b = HDR_MAC_LABEL.to_vec();
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.vault_id);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.kdf.canonical());
        b.extend_from_slice(&(self.slots.len() as u32).to_be_bytes());
        for s in &self.slots {
            b.extend_from_slice(&s.slot_id);
            b.push(s.role.byte());
            b.push(s.status.byte());
            push_lv(&mut b, &s.pk);
            push_lv(&mut b, &s.enc);
            push_lv(&mut b, &s.ct);
        }
        b
    }

    pub fn slot(&self, id: &Id) -> Option<&Slot> {
        self.slots.iter().find(|s| &s.slot_id == id)
    }
}

pub fn record_aad(vault_id: &Id, record_id: &Id) -> Vec<u8> {
    let mut b = AAD_RECORD.to_vec();
    b.extend_from_slice(vault_id);
    b.extend_from_slice(record_id);
    b
}
