//! DuoVerrou core: zero-knowledge vault, USB key slots, recovery.
//!
//! Design documents: `docs/CRYPTOGRAPHIC_SPECIFICATION.md`,
//! `docs/USB_DEVICE_SPECIFICATION.md`, `docs/RECOVERY_DESIGN.md`.
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod calendar;
pub mod domains;
pub mod native;
pub mod crypto;
pub mod entry;
pub mod error;
pub mod finance;
pub mod format;
pub mod money;
pub mod generator;
pub mod keyfile;
pub mod recovery;
pub mod usb;
pub mod vault;

pub use error::{IntegrityIssue, Result, VaultError};
pub use format::{KdfPolicy, Role, SlotStatus};
pub use vault::{create_vault, inspect_backup, restore_backup, CreateOptions, LockedVault, Session, UnlockOptions};

#[cfg(test)]
mod tests;
