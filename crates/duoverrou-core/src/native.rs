//! Browser extension channel (Phase 4, stage 6): framing, pairing and the
//! encrypted, replay-proof message channel. Transport-independent, so it is
//! tested here; the desktop app wires it to the named pipe.
//!
//! - **Framing** is Chrome native messaging's: 4-byte little-endian length
//!   + UTF-8 JSON, with DuoVerrou's own size limits.
//! - **Pairing**: the extension makes an X25519 key pair (WebCrypto,
//!   non-exportable); the desktop makes one per pairing and keeps it **in
//!   the vault**. Both sides show the same 6-digit code, derived from both
//!   public keys, and the user confirms it in the desktop app.
//! - **Each connection**: both sides send 32 random bytes; two keys
//!   (one per direction) = HKDF-SHA256(X25519 shared secret, salt =
//!   extension nonce ‖ desktop nonce, info = "DUOVERROU/v1/native/<dir>").
//!   Messages are AES-256-GCM (WebCrypto has no ChaCha20-Poly1305) with a
//!   strictly increasing 64-bit counter as nonce and in the AAD: a replayed,
//!   dropped or reordered message is rejected and ends the connection.

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, hkdf_sha256};
use crate::domains::{match_account, MatchKind};
use crate::entry::Classification;
use crate::error::{Result, VaultError};
use crate::vault::{now, Session};

/// Largest message accepted from the browser side.
pub const MAX_REQUEST: usize = 64 * 1024;
/// Largest message the desktop sends back.
pub const MAX_REPLY: usize = 256 * 1024;
pub const CHANNEL_INFO: &[u8] = b"DUOVERROU/v1/native";
const CODE_INFO: &[u8] = b"DUOVERROU/v1/pair-code";
pub const KIND_BROWSER: &str = "browser_pairing";

// ------------------------------------------------------------------ framing

/// Read one frame. `Ok(None)` at a clean end of stream; an error for a
/// frame over `max` bytes (the stream must then be closed: it cannot be
/// resynchronised).
pub fn read_frame<R: Read>(r: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_le_bytes(len) as usize;
    if n == 0 || n > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame size out of range"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_frame<W: Write>(w: &mut W, data: &[u8], max: usize) -> io::Result<()> {
    if data.is_empty() || data.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame size out of range"));
    }
    w.write_all(&(data.len() as u32).to_le_bytes())?;
    w.write_all(data)?;
    w.flush()
}

// ------------------------------------------------------------------ pairing code

/// Six-digit comparison code shown on both sides during pairing. Any
/// change to either public key changes it (SHA-256 over both keys).
pub fn pairing_code(ext_pub: &[u8; 32], desk_pub: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(CODE_INFO.len() + 64);
    data.extend_from_slice(CODE_INFO);
    data.extend_from_slice(ext_pub);
    data.extend_from_slice(desk_pub);
    let h = crypto::sha256(&data);
    let v = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{v:06}")
}

// ------------------------------------------------------------------ channel

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Desktop,
    Extension,
}

/// One direction's key and counter.
struct Half {
    cipher: Aes256Gcm,
    counter: u64,
    dir: u8,
}

/// An established, encrypted channel. Dropped on the first error.
pub struct Channel {
    send: Half,
    recv: Half,
}

fn x25519_shared(secret: &[u8; 32], their_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let s = x25519_dalek::StaticSecret::from(*secret);
    let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(*their_pub));
    // A low-order public key gives an all-zero secret: refuse it.
    if !shared.was_contributory() {
        return Err(VaultError::Crypto);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

/// A fresh desktop private key for a pairing request.
pub fn new_pairing_secret() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(crypto::random_array::<32>())
}

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}

fn aad(dir: u8, counter: u64) -> [u8; 12] {
    let mut a = [0u8; 12];
    a[..3].copy_from_slice(b"DV1");
    a[3] = dir;
    a[4..].copy_from_slice(&counter.to_be_bytes());
    a
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

impl Channel {
    /// Derive both directions' keys. `my_secret` is this side's X25519
    /// private key, `their_pub` the other side's public key.
    pub fn derive(side: Side, my_secret: &[u8; 32], their_pub: &[u8; 32], ext_nonce: &[u8; 32], desk_nonce: &[u8; 32]) -> Result<Channel> {
        let shared = x25519_shared(my_secret, their_pub)?;
        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(ext_nonce);
        salt[32..].copy_from_slice(desk_nonce);
        let key = |label: &[u8]| {
            let mut info = CHANNEL_INFO.to_vec();
            info.extend_from_slice(label);
            let k = hkdf_sha256(shared.as_ref(), Some(&salt), &info);
            Aes256Gcm::new(&Key::<Aes256Gcm>::from(*k))
        };
        let (e2d, d2e) = (key(b"/e2d"), key(b"/d2e"));
        Ok(match side {
            Side::Desktop => Channel { send: Half { cipher: d2e, counter: 0, dir: b'D' }, recv: Half { cipher: e2d, counter: 0, dir: b'E' } },
            Side::Extension => Channel { send: Half { cipher: e2d, counter: 0, dir: b'E' }, recv: Half { cipher: d2e, counter: 0, dir: b'D' } },
        })
    }

    /// Encrypt the next outgoing message; returns (counter, ciphertext).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
        let c = self.send.counter;
        self.send.counter = c.checked_add(1).ok_or(VaultError::Crypto)?;
        let ct = self
            .send
            .cipher
            .encrypt(&Nonce::from(nonce(c)), Payload { msg: plaintext, aad: &aad(self.send.dir, c) })
            .map_err(|_| VaultError::Crypto)?;
        Ok((c, ct))
    }

    /// Decrypt the next incoming message. Its counter must be exactly the
    /// next one expected: replays, gaps and reordering are refused.
    pub fn open(&mut self, counter: u64, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if counter != self.recv.counter {
            return Err(VaultError::RecordTampered);
        }
        let pt = self
            .recv
            .cipher
            .decrypt(&Nonce::from(nonce(counter)), Payload { msg: ct, aad: &aad(self.recv.dir, counter) })
            .map_err(|_| VaultError::RecordTampered)?;
        self.recv.counter = counter.checked_add(1).ok_or(VaultError::Crypto)?;
        Ok(Zeroizing::new(pt))
    }
}

// ------------------------------------------------------------------ pairings in the vault

/// A paired browser profile. The desktop's private key for it lives only
/// inside the encrypted vault.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PairingRecord {
    id: String,
    name: String,
    ext_pub: String,
    desk_secret: String,
    created_at: u64,
}

/// What the UI may show about a pairing (no key material).
#[derive(Debug, Clone, Serialize)]
pub struct PairingView {
    pub id: String,
    pub name: String,
    pub created_at: u64,
}

fn key32(hex_str: &str) -> Result<[u8; 32]> {
    hex::decode(hex_str).ok().and_then(|v| v.try_into().ok()).ok_or(VaultError::RecordTampered)
}

/// One account offered for a site, as the browser may see it: no record id
/// (the desktop hands out one-time handles), no secrets.
#[derive(Debug, Clone, Serialize)]
pub struct SiteAccount {
    #[serde(skip)]
    pub entry_id: String,
    pub title: String,
    pub display_name: String,
    pub username: String,
    pub kind: MatchKind,
    pub classification: Classification,
}

impl Session {
    /// Store a pairing the user approved: the browser's public key and the
    /// desktop's private key for it (made with `new_pairing_secret`, whose
    /// public half was used for the comparison code). Returns the pairing id.
    pub fn pair_browser(&mut self, name: &str, ext_pub: &[u8; 32], secret: &[u8; 32]) -> Result<String> {
        let name: String = name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        // Refuse a degenerate extension key now rather than at first use.
        x25519_shared(secret, ext_pub)?;
        let rec = PairingRecord {
            id: String::new(),
            name: if name.is_empty() { "Browser".into() } else { name },
            ext_pub: hex::encode(ext_pub),
            desk_secret: hex::encode(secret),
            created_at: now(),
        };
        self.put_item(KIND_BROWSER, None, |id| {
            let mut r = rec.clone();
            r.id = id.to_string();
            r
        })
    }

    pub fn browser_pairings(&self) -> Result<Vec<PairingView>> {
        let mut v: Vec<PairingRecord> = self.list_items(KIND_BROWSER)?;
        v.sort_by_key(|p| p.created_at);
        Ok(v.iter().map(|p| PairingView { id: p.id.clone(), name: p.name.clone(), created_at: p.created_at }).collect())
    }

    /// The desktop's private key and the extension's public key for a pairing.
    pub fn pairing_keys(&self, id: &str) -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
        let p: PairingRecord = self.get_item(KIND_BROWSER, id)?;
        Ok((Zeroizing::new(key32(&p.desk_secret)?), key32(&p.ext_pub)?))
    }

    pub fn revoke_pairing(&mut self, id: &str) -> Result<()> {
        self.delete_item(KIND_BROWSER, id)
    }

    /// Accounts that belong to `page_host` (already normalised by
    /// `domains::parse_origin`), best matches first.
    pub fn accounts_for_site(&self, page_host: &str) -> Result<Vec<SiteAccount>> {
        let mut out: Vec<SiteAccount> = self
            .all_entries()?
            .iter()
            .filter_map(|e| {
                match_account(&e.data.domain, &e.data.related_domains, page_host).map(|kind| SiteAccount {
                    entry_id: e.id.clone(),
                    title: e.data.title.clone(),
                    display_name: e.data.display_name.clone(),
                    username: if e.data.username.is_empty() { e.data.email.clone() } else { e.data.username.clone() },
                    kind,
                    classification: e.data.classification,
                })
            })
            .collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Channel, Channel) {
        let e_secret = crypto::random_array::<32>();
        let d_secret = crypto::random_array::<32>();
        let (en, dn) = (crypto::random_array::<32>(), crypto::random_array::<32>());
        let ext = Channel::derive(Side::Extension, &e_secret, &x25519_public(&d_secret), &en, &dn).unwrap();
        let desk = Channel::derive(Side::Desktop, &d_secret, &x25519_public(&e_secret), &en, &dn).unwrap();
        (ext, desk)
    }

    #[test]
    fn messages_flow_both_ways() {
        let (mut ext, mut desk) = pair();
        for i in 0..5u8 {
            let (c, ct) = ext.seal(&[i; 10]).unwrap();
            assert_eq!(desk.open(c, &ct).unwrap().as_slice(), &[i; 10]);
            let (c, ct) = desk.seal(b"reply").unwrap();
            assert_eq!(ext.open(c, &ct).unwrap().as_slice(), b"reply");
        }
    }

    #[test]
    fn replay_reorder_tamper_and_reflection_are_refused() {
        let (mut ext, mut desk) = pair();
        let (c0, m0) = ext.seal(b"first").unwrap();
        let (c1, m1) = ext.seal(b"second").unwrap();
        assert!(desk.open(c1, &m1).is_err(), "out of order");
        let (mut ext, mut desk) = pair();
        let (c0b, m0b) = ext.seal(b"first").unwrap();
        desk.open(c0b, &m0b).unwrap();
        assert!(desk.open(c0b, &m0b).is_err(), "replay");
        let (c1b, mut m1b) = ext.seal(b"second").unwrap();
        m1b[0] ^= 1;
        assert!(desk.open(c1b, &m1b).is_err(), "tampered");
        // A message cannot be bounced back to its sender (direction is bound).
        let (mut ext2, _desk2) = pair();
        let (c, m) = ext2.seal(b"x").unwrap();
        assert!(ext2.open(c, &m).is_err(), "reflected");
        // Messages from another session (other nonces) never open.
        let _ = (c0, m0);
        let (_, mut other_desk) = pair();
        assert!(other_desk.open(c0, &pair().0.seal(b"first").unwrap().1).is_err());
    }

    #[test]
    fn low_order_keys_are_refused() {
        let zero = [0u8; 32];
        let s = crypto::random_array::<32>();
        assert!(Channel::derive(Side::Desktop, &s, &zero, &zero, &zero).is_err());
    }

    #[test]
    fn pairing_code_depends_on_both_keys() {
        let (a, b) = (crypto::random_array::<32>(), crypto::random_array::<32>());
        let code = pairing_code(&a, &b);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|c| c.is_ascii_digit()));
        assert_eq!(code, pairing_code(&a, &b));
        let mut b2 = b;
        b2[31] ^= 1;
        assert_ne!(pairing_code(&a, &b2), code);
    }

    /// Fixed inputs shared with the extension's test (apps/extension/test):
    /// both implementations must produce exactly these bytes.
    #[test]
    fn known_answer_vector() {
        let ext_secret = [0x11u8; 32];
        let desk_secret = [0x22u8; 32];
        let (ext_pub, desk_pub) = (x25519_public(&ext_secret), x25519_public(&desk_secret));
        let (en, dn) = ([0x33u8; 32], [0x44u8; 32]);
        let mut ext = Channel::derive(Side::Extension, &ext_secret, &desk_pub, &en, &dn).unwrap();
        let mut desk = Channel::derive(Side::Desktop, &desk_secret, &ext_pub, &en, &dn).unwrap();
        let (_, e0) = ext.seal(b"{\"type\":\"status\",\"id\":1}").unwrap();
        let (_, d0) = desk.seal(b"{\"id\":1,\"ok\":true}").unwrap();
        let got = format!("{}|{}|{}|{}|{}", hex::encode(ext_pub), hex::encode(desk_pub), pairing_code(&ext_pub, &desk_pub), hex::encode(e0), hex::encode(d0));
        assert_eq!(got, KNOWN_VECTOR);
    }
    const KNOWN_VECTOR: &str = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13|0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20|433186|24785a7570fdb149be2be201bb483efc1eedd298bda8bcb2f526a167c49468136c0ebe6415a01b3e|8a9b34ccbdaf0bc30cfded36fb83662c7ff0cef67ca3cdef75d7b08278cd29978081";

    #[test]
    fn framing_limits() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"t\":\"hello\"}", MAX_REQUEST).unwrap();
        let mut r = buf.as_slice();
        assert_eq!(read_frame(&mut r, MAX_REQUEST).unwrap().unwrap(), b"{\"t\":\"hello\"}");
        assert!(read_frame(&mut r, MAX_REQUEST).unwrap().is_none(), "clean end");
        let huge = (MAX_REQUEST as u32 + 1).to_le_bytes();
        assert!(read_frame(&mut huge.as_slice(), MAX_REQUEST).is_err());
        assert!(read_frame(&mut [0u8, 0, 0, 0].as_slice(), MAX_REQUEST).is_err(), "empty frame");
        assert!(read_frame(&mut [5u8, 0, 0, 0, b'a'].as_slice(), MAX_REQUEST).is_err(), "truncated");
        assert!(write_frame(&mut Vec::new(), &vec![1u8; MAX_REQUEST + 1], MAX_REQUEST).is_err());
    }
}
