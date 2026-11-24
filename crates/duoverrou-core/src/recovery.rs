//! Paper recovery code (docs/RECOVERY_DESIGN.md §1).
//! 32-byte X25519 private key + 2-byte checksum, Base32 without padding,
//! displayed as `DVR1-XXXXX-XXXXX-...`.

use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::crypto::{random_key, sha256, SecretKey};
use crate::error::{Result, VaultError};

const PREFIX: &str = "DVR1";
const CHECK_LABEL: &[u8] = b"DUOVERROU/v1/recovery-code";

fn checksum(key: &[u8]) -> [u8; 2] {
    let mut input = Zeroizing::new(CHECK_LABEL.to_vec());
    input.extend_from_slice(key);
    let h = sha256(&input);
    [h[0], h[1]]
}

pub struct RecoveryCode {
    pub key: SecretKey,
}

impl RecoveryCode {
    pub fn generate() -> Self {
        RecoveryCode { key: random_key() }
    }

    /// Human-readable form. Show once; never log.
    pub fn display(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(34));
        raw.extend_from_slice(self.key.as_ref());
        raw.extend_from_slice(&checksum(self.key.as_ref()));
        let b32 = Zeroizing::new(BASE32_NOPAD.encode(&raw));
        let mut out = Zeroizing::new(String::from(PREFIX));
        for chunk in b32.as_bytes().chunks(5) {
            out.push('-');
            out.push_str(std::str::from_utf8(chunk).unwrap());
        }
        out
    }

    /// Parse hand-typed input. Forgiving for non-technical users: ignores
    /// case, spaces and dashes; the `DVR1` prefix is optional; the digits
    /// 0/1/8 (absent from the Base32 alphabet) are read as O/I/B. The
    /// checksum still rejects any real typo before an unlock is attempted.
    pub fn parse(input: &str) -> Result<Self> {
        let mut cleaned = Zeroizing::new(String::new());
        for c in input.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            cleaned.push(c.to_ascii_uppercase());
        }
        let rest = cleaned.strip_prefix(PREFIX).unwrap_or(&cleaned);
        let body: Zeroizing<String> = Zeroizing::new(
            rest.chars()
                .map(|c| match c {
                    '0' => 'O',
                    '1' => 'I',
                    '8' => 'B',
                    other => other,
                })
                .collect(),
        );
        let raw = Zeroizing::new(
            BASE32_NOPAD.decode(body.as_bytes()).map_err(|_| VaultError::InvalidRecoveryCode)?,
        );
        if raw.len() != 34 || !crate::crypto::ct_eq(&checksum(&raw[..32]), &raw[32..]) {
            return Err(VaultError::InvalidRecoveryCode);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&raw[..32]);
        Ok(RecoveryCode { key })
    }
}
