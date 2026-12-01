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
    // ---- Format v2 fields (absent in older vaults; `serde(default)`).
    /// Full sign-in address, e.g. `https://accounts.example.com/login`.
    #[serde(default)]
    pub url: String,
    /// Optional label to tell several accounts on one site apart ("Work").
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favourite: bool,
    /// Subscription this account pays for (record id, hex).
    #[serde(default)]
    pub subscription_id: Option<String>,
    /// Other hosts the user approved for this account (D2/D5: never
    /// inferred automatically; visible and removable).
    #[serde(default)]
    pub related_domains: Vec<RelatedDomain>,
}

/// A host the user explicitly linked to an account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct RelatedDomain {
    pub domain: String,
    pub approved_at: u64,
}

impl EntryInput {
    /// True if this entry uses fields that older DuoVerrou versions would
    /// silently drop when re-saving it, so the vault must be marked format v2.
    pub fn uses_v2_fields(&self) -> bool {
        !self.url.is_empty()
            || !self.display_name.is_empty()
            || !self.tags.is_empty()
            || self.favourite
            || self.subscription_id.is_some()
            || !self.related_domains.is_empty()
    }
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
    pub display_name: String,
    pub url: String,
    pub favourite: bool,
    pub tags: Vec<String>,
    pub subscription_id: Option<String>,
}

pub const MAX_HISTORY: usize = 10;
