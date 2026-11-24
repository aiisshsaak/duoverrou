use proptest::prelude::*;

use crate::crypto;
use crate::format::{Role, INFO_HEADER_MAC, INFO_RECORD_KEY};
use crate::generator::{estimate_bits, generate_password, GeneratorOptions};
use crate::keyfile::KeyFile;
use crate::recovery::RecoveryCode;

// ---------------------------------------------------------------- KATs

#[test]
fn kat_sha256_abc() {
    assert_eq!(
        hex::encode(crypto::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn kat_hkdf_rfc5869_case1() {
    let ikm = [0x0bu8; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 42];
    hk.expand(&info, &mut okm).unwrap();
    assert_eq!(
        hex::encode(okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn kat_hmac_sha256_rfc4231_case2() {
    assert_eq!(
        hex::encode(crypto::hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

/// Format regression vectors: subkey derivation must never silently change.
#[test]
fn format_v1_subkey_vectors() {
    let vek = [7u8; 32];
    let k_rec = crypto::hkdf_sha256(&vek, None, INFO_RECORD_KEY);
    let k_mac = crypto::hkdf_sha256(&vek, None, INFO_HEADER_MAC);
    assert_ne!(k_rec.as_ref(), k_mac.as_ref());
    assert_eq!(hex::encode(k_rec.as_ref()), "b30af54ebb478986213a85d33bd1a1d44b53b63907d20ec250da893a17e01da8");
    assert_eq!(hex::encode(k_mac.as_ref()), "e992c32f450f5f9011f15edeed29a69c96d4e52abd8e5a6935e1fe3f6536ac50");
}

#[test]
fn argon2id_is_deterministic_and_salt_sensitive() {
    let mut p = crate::format::KdfPolicy::insecure_for_tests().params().unwrap();
    let a = crypto::derive_passphrase_key(b"pw", &p).unwrap();
    let b = crypto::derive_passphrase_key(b"pw", &p).unwrap();
    assert_eq!(a.as_ref(), b.as_ref());
    p.salt[0] ^= 1;
    let c = crypto::derive_passphrase_key(b"pw", &p).unwrap();
    assert_ne!(a.as_ref(), c.as_ref());
}

#[test]
fn production_policy_refuses_weak_memory() {
    let mut p = crate::format::KdfPolicy::production();
    p.m_kib = 1024;
    assert!(p.params().is_err());
}

#[test]
fn hpke_psk_requires_matching_psk_and_aad() {
    let sk = crypto::random_key();
    let pk = crypto::x25519_public(&sk).unwrap();
    let psk = crypto::random_key();
    let env = crypto::hpke_seal(&pk, Some(&psk), b"info", b"aad", b"payload").unwrap();
    let ok = crypto::hpke_open(&sk, Some(&psk), b"info", b"aad", &env.enc, &env.ct).unwrap();
    assert_eq!(ok.as_slice(), b"payload");
    let wrong_psk = crypto::random_key();
    assert!(crypto::hpke_open(&sk, Some(&wrong_psk), b"info", b"aad", &env.enc, &env.ct).is_err());
    assert!(crypto::hpke_open(&sk, Some(&psk), b"info", b"AAD", &env.enc, &env.ct).is_err());
    assert!(crypto::hpke_open(&sk, None, b"info", b"aad", &env.enc, &env.ct).is_err());
    let other = crypto::random_key();
    assert!(crypto::hpke_open(&other, Some(&psk), b"info", b"aad", &env.enc, &env.ct).is_err());
}

#[test]
fn aead_nonces_are_unique() {
    let k = crypto::random_key();
    let a = crypto::aead_seal(&k, b"x", b"").unwrap();
    let b = crypto::aead_seal(&k, b"x", b"").unwrap();
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ct, b.ct);
}

// ---------------------------------------------------------------- key file

#[test]
fn keyfile_roundtrip_and_corruption() {
    let kf = KeyFile::generate([1; 16], Role::Backup);
    let bytes = kf.encode();
    let back = KeyFile::decode(bytes.as_ref()).unwrap();
    assert_eq!(back.slot_id, kf.slot_id);
    assert_eq!(back.role, Role::Backup);
    for i in [0usize, 9, 10, 20, 50, 100] {
        let mut bad = *bytes;
        bad[i] ^= 0x40;
        assert!(KeyFile::decode(&bad).is_err(), "byte {i} corruption not detected");
    }
    assert!(KeyFile::decode(&bytes[..127]).is_err());
}

proptest! {
    #[test]
    fn keyfile_decode_never_panics(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = KeyFile::decode(&data);
    }

    #[test]
    fn recovery_parse_never_panics(s in ".{0,120}") {
        let _ = RecoveryCode::parse(&s);
    }

    #[test]
    fn aead_roundtrip(pt in proptest::collection::vec(any::<u8>(), 0..2048), aad in proptest::collection::vec(any::<u8>(), 0..64)) {
        let k = crypto::random_key();
        let s = crypto::aead_seal(&k, &pt, &aad).unwrap();
        let out = crypto::aead_open(&k, &s.nonce, &s.ct, &aad).unwrap();
        prop_assert_eq!(out.as_slice(), pt.as_slice());
    }

    #[test]
    fn aead_detects_any_bitflip(pt in proptest::collection::vec(any::<u8>(), 1..256), pos in any::<usize>(), bit in 0u8..8) {
        let k = crypto::random_key();
        let s = crypto::aead_seal(&k, &pt, b"aad").unwrap();
        let mut ct = s.ct.clone();
        let i = pos % ct.len();
        ct[i] ^= 1 << bit;
        prop_assert!(crypto::aead_open(&k, &s.nonce, &ct, b"aad").is_err());
    }

    #[test]
    fn generator_respects_options(len in 8usize..64, lower: bool, upper: bool, digits: bool, symbols: bool) {
        let o = GeneratorOptions { length: len, lowercase: lower, uppercase: upper, digits, symbols, exclude_ambiguous: true };
        let pw = generate_password(&o);
        prop_assert_eq!(pw.chars().count(), len);
        if digits { prop_assert!(pw.chars().any(|c| c.is_ascii_digit())); }
        if upper { prop_assert!(pw.chars().any(|c| c.is_ascii_uppercase())); }
        prop_assert!(!pw.chars().any(|c| "Il1O0o|".contains(c)));
    }
}

// ---------------------------------------------------------------- recovery code

#[test]
fn recovery_code_roundtrip_and_typo_detection() {
    let c = RecoveryCode::generate();
    let shown = c.display();
    assert!(shown.starts_with("DVR1-"));
    let parsed = RecoveryCode::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(parsed.key.as_ref(), c.key.as_ref());
    // Single-character typo is rejected by the checksum.
    let mut typo: Vec<char> = shown.chars().collect();
    let i = 10;
    typo[i] = if typo[i] == 'A' { 'B' } else { 'A' };
    let typo: String = typo.into_iter().collect();
    assert!(RecoveryCode::parse(&typo).is_err());
}

#[test]
fn recovery_code_input_is_forgiving() {
    let c = RecoveryCode::generate();
    let shown = c.display();
    let body = shown.strip_prefix("DVR1-").unwrap();
    // Without prefix, lowercase, spaces instead of dashes.
    let p = RecoveryCode::parse(&body.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(p.key.as_ref(), c.key.as_ref());
    // Look-alike digits typed instead of letters.
    let lookalike = body.replace('O', "0").replace('I', "1").replace('B', "8");
    let p = RecoveryCode::parse(&lookalike).unwrap();
    assert_eq!(p.key.as_ref(), c.key.as_ref());
    // Missing a group is rejected.
    assert!(RecoveryCode::parse(&body[..body.len() - 6]).is_err());
}

// ---------------------------------------------------------------- generator

#[test]
fn generator_outputs_are_unique_and_strong() {
    let o = GeneratorOptions::default();
    let a = generate_password(&o);
    let b = generate_password(&o);
    assert_ne!(*a, *b);
    assert!(estimate_bits(&a) >= 100);
    assert!(estimate_bits("password123") < 60);
    assert!(estimate_bits("aaaaaaaaaaaaaaaa") < 60);
}
