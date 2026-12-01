//! Regression tests for findings of the 2026-12 security audit
//! (SECURITY_AUDIT_REPORT.md). Synthetic data only.

use super::*;
use crate::error::{IntegrityIssue, VaultError};
use crate::format::{Role, SlotStatus, MAX_SLOTS};
use crate::keyfile::KeyFile;
use crate::vault::{LockedVault, UnlockOptions};

const ACCEPT: UnlockOptions = UnlockOptions { accept_integrity_issue: true };

/// DV-01: revoked slots stayed in the header forever, and a header with more
/// than MAX_SLOTS slots is refused on open. Ordinary use (replacing the paper
/// recovery code, enrolling and revoking keys) must never lock the user out.
#[test]
fn repeated_rotations_never_make_the_vault_unopenable() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let mut last_code = None;
    for _ in 0..(MAX_SLOTS + 4) {
        last_code = Some(s.rotate_recovery_code(PW).unwrap());
    }
    // Enrol and revoke a key a few times too.
    for _ in 0..3 {
        let d = s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02 (synthetic)").unwrap();
        s.revoke(PW, &d.slot_id).unwrap();
    }
    let secret = s.add_entry(sample_entry("Synthetic Mail", SECRET)).unwrap();
    drop(s);

    let lv = LockedVault::open(&env.vault).expect("the vault must still open");
    assert!(lv.header().slots.len() <= MAX_SLOTS);
    // Every remaining way in still works, and the data is intact.
    let s = lv.unlock_with_usb(&KeyFile::path_for(&env.usb1, &vid), PW).unwrap();
    assert_eq!(s.get_entry(&secret).unwrap().data.password, SECRET);
    drop(s);
    let code = last_code.unwrap();
    LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code(&code.display()).unwrap();
    // The revoked keys' history is still listed.
    let s = LockedVault::open(&env.vault).unwrap().unlock_with_usb(&KeyFile::path_for(&env.usb1, &vid), PW).unwrap();
    let revoked = s.devices().into_iter().filter(|d| d.status == SlotStatus::Revoked).count();
    assert!(revoked >= MAX_SLOTS, "revoked devices remain visible as history ({revoked})");
}

/// DV-02: generations come from unauthenticated places (backup file headers,
/// USB key pins). Adopting an absurd value must not overflow/wrap the vault
/// generation, which would disable rollback detection for good.
#[test]
fn absurd_generation_from_a_forged_backup_or_pin_is_refused() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let before = s.generation();
    assert!(matches!(s.adopt_as_latest(u64::MAX), Err(VaultError::PolicyViolation(_))));
    assert_eq!(s.generation(), before, "nothing changed");
    s.add_entry(sample_entry("Still works", SECRET)).unwrap();
    assert_eq!(s.generation(), before + 1);
    drop(s);

    // A key whose pin was set to u64::MAX: rollback is reported, and accepting
    // it is refused instead of wrapping the generation to zero.
    let key = KeyFile::path_for(&env.usb1, &vid);
    let mut kf = KeyFile::read(&key).unwrap();
    kf.seen_generation = u64::MAX;
    std::fs::write(&key, kf.encode().as_ref()).unwrap();
    let lv = LockedVault::open(&env.vault).unwrap();
    assert!(matches!(lv.unlock_with_usb(&key, PW), Err(VaultError::Integrity(IntegrityIssue::Rollback { .. }))));
    assert!(lv.unlock_with_usb_opts(&key, PW, ACCEPT).is_err());
    let g = LockedVault::open(&env.vault).unwrap().header().generation;
    assert_eq!(g, before + 1, "the vault generation was not wrapped");
}

/// DV-03: a malicious header (e.g. a poisoned backup restored from a shared
/// folder) must not be able to make an unlock attempt allocate gigabytes of
/// memory or run for minutes before failing.
#[test]
fn unlock_refuses_kdf_parameters_beyond_what_duoverrou_ever_creates() {
    let mut p = crate::format::KdfParams { alg: "argon2id".into(), v: 0x13, m_kib: 0, t: 3, p: 4, salt: vec![7u8; 16] };
    p.m_kib = 4 * 1024 * 1024; // 4 GiB, previously accepted
    assert!(p.validate_for_unlock().is_err());
    p.m_kib = 512 * 1024;
    p.t = 64; // previously accepted
    assert!(p.validate_for_unlock().is_err());
    p.t = 32;
    p.validate_for_unlock().unwrap();
}

// ------------------------------------------------------------------ invariants

use proptest::prelude::*;
use rusqlite::{params, Connection};

fn read_header_json(path: &std::path::Path) -> Vec<u8> {
    let c = Connection::open(path).unwrap();
    c.query_row("SELECT v FROM meta WHERE k='header'", [], |r| r.get(0)).unwrap()
}

fn write_header_json(path: &std::path::Path, raw: &[u8]) {
    let c = Connection::open(path).unwrap();
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![raw]).unwrap();
}

/// A record copied from another vault (same record id, valid ciphertext under
/// that vault's keys) is rejected: the AEAD binds vault id and record id.
#[test]
fn record_from_another_vault_is_rejected() {
    let (a, b) = (Env::new(), Env::new());
    let (mut sa, _) = create(&a);
    let (mut sb, _) = create(&b);
    let id = sa.add_entry(sample_entry("Vault A entry", SECRET)).unwrap();
    let idb = sb.add_entry(sample_entry("Vault B entry", "SYNTHETIC-other-Kk11")).unwrap();
    let (vid_b, rid) = (sb.vault_id(), hex::decode(&idb).unwrap());
    drop(sa);
    drop(sb);
    let src = Connection::open(&a.vault).unwrap();
    let (nonce, ct): (Vec<u8>, Vec<u8>) = src
        .query_row("SELECT nonce, ct FROM records WHERE id=?1", params![hex::decode(&id).unwrap()], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    let dst = Connection::open(&b.vault).unwrap();
    dst.execute("UPDATE records SET nonce=?1, ct=?2 WHERE id=?3", params![nonce, ct, rid]).unwrap();
    drop((src, dst));
    // Even when the user accepts the integrity warning, the foreign record never decrypts.
    let s = LockedVault::open(&b.vault).unwrap().unlock_with_usb_opts(&KeyFile::path_for(&b.usb1, &vid_b), PW, ACCEPT).unwrap();
    assert!(matches!(s.get_entry(&idb), Err(VaultError::RecordTampered)));
}

/// Truncated or partially written backups never open as a vault with
/// silently missing or altered data.
#[test]
fn truncated_backups_never_yield_wrong_data() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    for i in 0..5 {
        s.add_entry(sample_entry(&format!("Synthetic {i}"), SECRET)).unwrap();
    }
    let backup = s.write_backup(&env.usb2).unwrap();
    let expected: Vec<String> = s.list_entries().unwrap().into_iter().map(|e| e.id).collect();
    drop(s);
    let full = std::fs::read(&backup).unwrap();
    let key = KeyFile::path_for(&env.usb1, &vid);
    for cut in [0, 1, 100, 512, 4096, full.len() / 2, full.len() - 4096, full.len() - 1] {
        let p = env.root.join(format!("cut-{cut}.dvbackup"));
        std::fs::write(&p, &full[..cut.min(full.len())]).unwrap();
        let Ok(lv) = LockedVault::open(&p) else { continue };
        let Ok(s) = lv.unlock_with_usb(&key, PW) else { continue };
        let got: Vec<String> = s.list_entries().map(|l| l.into_iter().map(|e| e.id).collect()).unwrap_or_default();
        assert_eq!(got, expected, "a truncated backup (cut at {cut}) opened with different contents");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Any single-byte change to the stored header either makes it unreadable
    /// or makes unlocking fail; it never unlocks into a different state.
    #[test]
    fn mutated_header_never_unlocks(pos in any::<usize>(), byte in any::<u8>()) {
        let env = Env::new();
        let (s, _) = create(&env);
        let vid = s.vault_id();
        drop(s);
        let original = LockedVault::open(&env.vault).unwrap().header().mac_input();
        let mut raw = read_header_json(&env.vault);
        let i = pos % raw.len();
        prop_assume!(raw[i] != byte);
        raw[i] = byte;
        write_header_json(&env.vault, &raw);
        if let Ok(lv) = LockedVault::open(&env.vault) {
            let r = lv.unlock_with_usb_opts(&KeyFile::path_for(&env.usb1, &vid), PW, ACCEPT);
            // JSON-equivalent edits (e.g. whitespace) leave the header unchanged.
            if r.is_ok() {
                prop_assert_eq!(lv.header().mac_input(), original);
            }
        }
    }

    /// Wrong passphrases never unlock, whatever they are.
    #[test]
    fn wrong_passphrase_never_unlocks(pw in "[ -~]{0,40}") {
        prop_assume!(pw != PW);
        let env = Env::new();
        let (s, _) = create(&env);
        let vid = s.vault_id();
        drop(s);
        let r = LockedVault::open(&env.vault).unwrap().unlock_with_usb_opts(&KeyFile::path_for(&env.usb1, &vid), &pw, ACCEPT);
        prop_assert!(r.is_err());
    }

    /// Random recovery codes never unlock.
    #[test]
    fn random_recovery_code_never_unlocks(seed in any::<[u8; 32]>()) {
        let env = Env::new();
        let (s, real) = create(&env);
        drop(s);
        let other = crate::recovery::RecoveryCode { key: zeroize::Zeroizing::new(seed) };
        prop_assume!(other.display().as_str() != real.display().as_str());
        let r = LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code_opts(&other.display(), ACCEPT);
        prop_assert!(r.is_err());
    }
}
