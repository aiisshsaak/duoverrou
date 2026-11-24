//! Vault entry model. Everything here is encrypted at rest as one record.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Critical,
    High,
    #[default]
    Normal,
    Low,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: String,
    pub replaced_at: u64,
}

/// Fields the user can edit.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntryInput {
    pub title: String,
    /// Exact registered domain, e.g. `accounts.example.com`.
    pub domain: String,
    pub username: String,
    pub password: String,
    pub email: String,
    pub notes: String,
    pub recovery_codes: Vec<String>,
    pub totp_info: String,
    pub category: String,
    pub classification: Classification,
    pub expires_after_days: Option<u32>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub id: String,
    #[serde(flatten)]
    pub data: EntryInput,
    pub created_at: u64,
    pub modified_at: u64,
    pub password_changed_at: u64,
    pub password_history: Vec<PasswordHistoryItem>,
}

/// Safe-to-list view: never contains the password, notes or recovery codes.
#[derive(Debug, Clone, Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub domain: String,
    pub username: String,
    pub email: String,
    pub category: String,
    pub classification: Classification,
    pub modified_at: u64,
    pub password_changed_at: u64,
    pub has_totp: bool,
    pub strength_bits: u32,
    pub weak: bool,
    pub reused: bool,
    pub expired: bool,
}

pub const MAX_HISTORY: usize = 10;
