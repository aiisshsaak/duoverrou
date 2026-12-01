use serde::Serialize;
use thiserror::Error;

/// Integrity problems found while unlocking. The vault *can* be opened, but
/// only after the user has been told and has explicitly accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntegrityIssue {
    /// The vault file is older than a version this USB key has already seen:
    /// it may have been replaced by an older copy (rollback).
    Rollback { vault_generation: u64, seen_generation: u64 },
    /// Encrypted records were removed, added or swapped outside DuoVerrou.
    ContentsMismatch,
}

impl std::fmt::Display for IntegrityIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntegrityIssue::Rollback { vault_generation, seen_generation } => write!(
                f,
                "this vault file (version {vault_generation}) is older than one this USB key has already seen (version {seen_generation})"
            ),
            IntegrityIssue::ContentsMismatch => write!(f, "the vault's records were changed outside DuoVerrou"),
        }
    }
}

/// All errors surfaced by duoverrou-core.
///
/// Error messages never contain secret material. `AuthenticationFailed` is
/// deliberately generic: it does not reveal whether the passphrase or the key
/// file was wrong.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("authentication failed: wrong passphrase, wrong key or revoked device")]
    AuthenticationFailed,
    #[error("vault header failed integrity verification (possible tampering)")]
    HeaderTampered,
    #[error("an encrypted record failed integrity verification (possible tampering)")]
    RecordTampered,
    #[error("invalid USB key file: {0}")]
    InvalidKeyFile(&'static str),
    #[error("this USB key belongs to a different vault")]
    KeyFileVaultMismatch,
    #[error("this USB key is not enrolled in the vault")]
    SlotNotFound,
    #[error("this USB key has been revoked")]
    SlotRevoked,
    #[error("key-derivation parameters are outside the accepted range")]
    KdfParamsOutOfRange,
    #[error("passphrase does not meet the minimum policy: {0}")]
    WeakPassphrase(&'static str),
    #[error("unsupported vault format or version")]
    UnsupportedFormat,
    #[error("invalid recovery code")]
    InvalidRecoveryCode,
    #[error("operation refused: {0}")]
    PolicyViolation(&'static str),
    #[error("item not found")]
    NotFound,
    #[error("a USB key for this vault already exists on that drive")]
    KeyFileExists,
    #[error("integrity check failed: {0}")]
    Integrity(IntegrityIssue),
    #[error("the vault was changed by another DuoVerrou window or program since it was unlocked; lock and unlock it again")]
    ConcurrentModification,
    #[error("refused to use a linked file or folder (symbolic link or junction) on this drive")]
    LinkRefused,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("storage error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encoding error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;
