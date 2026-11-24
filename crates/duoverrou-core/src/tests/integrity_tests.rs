//! Anti-rollback and record-set integrity (spec §5.7). Synthetic data only.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{params, Connection};

use super::*;
use crate::error::{IntegrityIssue, VaultError};
use crate::format::Role;
use crate::keyfile::KeyFile;
use crate::usb::{spawn_removal_watcher, KeyPresence};
use crate::vault::{inspect_backup, LockedVault, UnlockOptions};

const ACCEPT: UnlockOptions = UnlockOptions { accept_integrity_issue: true };

fn unlock(env: &Env, vid: &[u8; 16], opts: UnlockOptions) -> crate::Result<Session> {
    LockedVault::open(&env.vault)?.unlock_with_usb_opts(&KeyFile::path_for(&env.usb1, vid), PW, opts)
}

fn snapshot(env: &Env, name: &str) -> std::path::PathBuf {
    let p = env.root.join(name);
    std::fs::copy(&env.vault, &p).unwrap();
    p
}

fn records(path: &std::path::Path) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let c = Connection::open(path).unwrap();
    let mut st = c.prepare("SELECT id, nonce, ct FROM records ORDER BY id").unwrap();
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    rows.map(|r| r.unwrap()).collect()
}

#[test]
fn generation_increases_on_every_change_and_pins_the_key() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let g0 = s.generation();
    let id = s.add_entry(sample_entry("Synthetic Mail", SECRET)).unwrap();
    s.update_entry(&id, sample_entry("Synthetic Mail", "SYNTHETIC-other-Qw77")).unwrap();
    s.delete_entry(&id).unwrap();
    assert_eq!(s.generation(), g0 + 3);
    assert_eq!(KeyFile::read(&env.key1(&s)).unwrap().seen_generation, s.generation());
    // Deleting something that does not exist changes nothing.
    assert!(matches!(s.delete_entry("00112233445566778899aabbccddeeff"), Err(VaultError::NotFound)));
    assert_eq!(s.generation(), g0 + 3);
}

#[test]
fn rollback_of_the_vault_file_is_detected() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.add_entry(sample_entry("Old entry", SECRET)).unwrap();
    let old = snapshot(&env, "old.dvdb");
    let newer = s.add_entry(sample_entry("Newer entry", SECRET)).unwrap();
    let seen = s.generation();
    drop(s);

    // Attacker (or a sync tool) puts the older file back.
    std::fs::copy(&old, &env.vault).unwrap();
    match unlock(&env, &vid, UnlockOptions::default()) {
        Err(VaultError::Integrity(IntegrityIssue::Rollback { vault_generation, seen_generation })) => {
            assert!(vault_generation < seen_generation);
            assert_eq!(seen_generation, seen);
        }
        other => panic!("expected rollback detection, got {:?}", other.err()),
    }

    // The user explicitly accepts: the vault opens, jumps past the pin, and
    // the next ordinary unlock is clean.
    let s = unlock(&env, &vid, ACCEPT).unwrap();
    assert!(s.generation() > seen);
    assert!(s.get_entry(&newer).is_err(), "the newer entry is genuinely missing from the old file");
    assert!(s.must_keep_backup(seen), "backups from the skipped version must be kept");
    drop(s);
    unlock(&env, &vid, UnlockOptions::default()).unwrap();
}

#[test]
fn swapping_in_an_older_record_is_detected() {
    let env = Env::new();
    let (mut s, code) = create(&env);
    let vid = s.vault_id();
    let id = s.add_entry(sample_entry("Synthetic Bank", SECRET)).unwrap();
    let old = snapshot(&env, "old.dvdb");
    s.update_entry(&id, sample_entry("Synthetic Bank", "SYNTHETIC-rotated-Pp42")).unwrap();
    drop(s);

    // Replace only that record's row with its older (validly encrypted) version;
    // the header is left untouched.
    let rid = hex::decode(&id).unwrap();
    let (_, nonce, ct) = records(&old).into_iter().find(|r| r.0 == rid).unwrap();
    let c = Connection::open(&env.vault).unwrap();
    c.execute("UPDATE records SET nonce=?1, ct=?2 WHERE id=?3", params![nonce, ct, rid]).unwrap();
    drop(c);

    assert!(matches!(unlock(&env, &vid, UnlockOptions::default()), Err(VaultError::Integrity(IntegrityIssue::ContentsMismatch))));
    // Also caught without a USB key (recovery code has no pin).
    let r = LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code(&code.display());
    assert!(matches!(r, Err(VaultError::Integrity(IntegrityIssue::ContentsMismatch))));
}

#[test]
fn deleting_a_record_outside_the_app_is_detected() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let id = s.add_entry(sample_entry("Synthetic Shop", SECRET)).unwrap();
    drop(s);
    let c = Connection::open(&env.vault).unwrap();
    c.execute("DELETE FROM records WHERE id=?1", params![hex::decode(&id).unwrap()]).unwrap();
    drop(c);
    assert!(matches!(unlock(&env, &vid, UnlockOptions::default()), Err(VaultError::Integrity(IntegrityIssue::ContentsMismatch))));
    // After explicit acceptance the vault re-baselines and opens normally again.
    drop(unlock(&env, &vid, ACCEPT).unwrap());
    unlock(&env, &vid, UnlockOptions::default()).unwrap();
}

#[test]
fn other_connected_key_reveals_rollback_after_recovery_code_unlock() {
    let env = Env::new();
    let (mut s, code) = create(&env);
    let old = snapshot(&env, "old.dvdb");
    s.add_entry(sample_entry("Newer entry", SECRET)).unwrap();
    let seen = s.generation();
    let key1 = env.key1(&s);
    drop(s);
    std::fs::copy(&old, &env.vault).unwrap();
    // The recovery code carries no pin, so the core cannot block this unlock...
    let s = LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code(&code.display()).unwrap();
    // ...but the master key, once connected, shows a newer version was seen.
    assert_eq!(s.pin_key(&key1).unwrap(), seen);
    assert!(seen > s.generation());
}

#[test]
fn pin_only_rises_and_does_not_trip_the_removal_watcher() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let key = env.key1(&s);
    let presence = KeyPresence::capture(&key).unwrap();
    let fired = Arc::new(AtomicBool::new(false));
    let f2 = fired.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let h = spawn_removal_watcher(presence, Duration::from_millis(5), stop.clone(), move || f2.store(true, Ordering::SeqCst));
    for i in 0..20 {
        s.add_entry(sample_entry(&format!("Synthetic {i}"), SECRET)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert!(!fired.load(Ordering::SeqCst), "pin updates must not look like a key swap");

    let g = s.generation();
    assert_eq!(KeyFile::read(&key).unwrap().seen_generation, g);
    assert!(!KeyFile::raise_pin(&key, g - 5).unwrap());
    assert_eq!(KeyFile::read(&key).unwrap().seen_generation, g);
}

#[test]
fn newer_backup_is_moved_aside_never_overwritten() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let folder = env.root.join("cloud");
    std::fs::create_dir_all(&folder).unwrap();
    let old = snapshot(&env, "old.dvdb");
    s.add_entry(sample_entry("Only in the newer copy", SECRET)).unwrap();
    let newer_gen = s.generation();
    let backup = s.write_backup_to_folder(&folder).unwrap();
    drop(s);

    std::fs::copy(&old, &env.vault).unwrap();
    let mut s = unlock(&env, &vid, ACCEPT).unwrap();
    s.add_entry(sample_entry("Written after the rollback", SECRET)).unwrap();
    s.write_backup_to_folder(&folder).unwrap();

    let kept = backup.with_extension(format!("kept-g{newer_gen}.dvbackup"));
    assert_eq!(inspect_backup(&kept).unwrap().generation, newer_gen, "newer copy preserved");
    assert_eq!(inspect_backup(&backup).unwrap().generation, s.generation());

    // An ordinary older backup is simply replaced (no kept file).
    s.enroll_usb(PW, &env.usb2, Role::RecoveryUsb, "USB 03 (synthetic)").unwrap();
    s.add_entry(sample_entry("Later", SECRET)).unwrap();
    s.write_backup(&env.usb2).unwrap();
    let n = std::fs::read_dir(env.usb2.join(crate::keyfile::KEY_DIR)).unwrap().count();
    assert_eq!(n, 2, "only the key file and one backup");
}
