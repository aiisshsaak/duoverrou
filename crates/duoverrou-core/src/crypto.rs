//! Thin, audited wrappers around standard primitives. No primitive here is
//! custom: Argon2id (RFC 9106), HPKE (RFC 9180), XChaCha20-Poly1305,
//! HKDF-SHA256 (RFC 5869), HMAC-SHA256 (RFC 2104).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::format::KdfParams;

type Kem = X25519HkdfSha256;

pub const KEY_LEN: usize = 32;
pub const XNONCE_LEN: usize = 24;
pub const PSK_ID: &[u8] = b"DUOVERROU/v1/passphrase";

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Fill `buf` from the operating-system CSPRNG. Panics only if the OS RNG is
/// unavailable, in which case no safe operation is possible.
pub fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("operating-system CSPRNG unavailable");
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    random_bytes(&mut b);
    b
}

pub fn random_key() -> SecretKey {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    random_bytes(k.as_mut());
    k
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// ---------------------------------------------------------------- Argon2id

/// Derive K_pw from the passphrase. Parameters must already be validated.
pub fn derive_passphrase_key(passphrase: &[u8], kdf: &KdfParams) -> Result<SecretKey> {
    let params = argon2::Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KEY_LEN))
        .map_err(|_| VaultError::KdfParamsOutOfRange)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase, &kdf.salt, out.as_mut())
        .map_err(|_| VaultError::Crypto)?;
    Ok(out)
}

// ---------------------------------------------------------------- HKDF / HMAC

pub fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> SecretKey {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, out.as_mut()).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

// ---------------------------------------------------------------- XChaCha20-Poly1305

pub struct Sealed {
    pub nonce: [u8; XNONCE_LEN],
    pub ct: Vec<u8>,
}

pub fn aead_seal(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let nonce: [u8; XNONCE_LEN] = random_array();
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::Crypto)?;
    Ok(Sealed { nonce, ct })
}

pub fn aead_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce: [u8; XNONCE_LEN] = nonce.try_into().map_err(|_| VaultError::RecordTampered)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| VaultError::RecordTampered)
}

// ---------------------------------------------------------------- HPKE (RFC 9180)

/// Public key for a 32-byte X25519 private key (clamped per RFC 9180 §7.1.3).
pub fn x25519_public(sk: &[u8; KEY_LEN]) -> Result<[u8; 32]> {
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(sk).map_err(|_| VaultError::Crypto)?;
    let pk = Kem::sk_to_pk(&sk);
    Ok(pk.to_bytes().into())
}

pub struct HpkeEnvelope {
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
}

/// Seal `plaintext` to `pk`. With `psk = Some(K_pw)` this is HPKE PSK mode
/// (USB slots); with `None` it is Base mode (recovery-code slot).
pub fn hpke_seal(
    pk: &[u8],
    psk: Option<&[u8; KEY_LEN]>,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeEnvelope> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(pk).map_err(|_| VaultError::Crypto)?;
    let mode = match psk {
        Some(psk) => OpModeS::Psk(PskBundle::new(psk, PSK_ID).map_err(|_| VaultError::Crypto)?),
        None => OpModeS::Base,
    };
    let (enc, ct) =
        hpke::single_shot_seal::<HpkeAead, HkdfSha256, Kem>(&mode, &pk, info, plaintext, aad)
            .map_err(|_| VaultError::Crypto)?;
    Ok(HpkeEnvelope { enc: enc.to_bytes().to_vec(), ct })
}

/// Open an HPKE envelope. Any failure maps to `AuthenticationFailed`.
pub fn hpke_open(
    sk: &[u8; KEY_LEN],
    psk: Option<&[u8; KEY_LEN]>,
    info: &[u8],
    aad: &[u8],
    enc: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(sk)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let mode = match psk {
        Some(psk) => OpModeR::Psk(
            PskBundle::new(psk, PSK_ID).map_err(|_| VaultError::AuthenticationFailed)?,
        ),
        None => OpModeR::Base,
    };
    hpke::single_shot_open::<HpkeAead, HkdfSha256, Kem>(&mode, &sk, &enc, info, ct, aad)
        .map(Zeroizing::new)
        .map_err(|_| VaultError::AuthenticationFailed)
}
