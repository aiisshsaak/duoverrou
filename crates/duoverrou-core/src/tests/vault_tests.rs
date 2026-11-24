use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};

use super::*;
use crate::error::VaultError;
use crate::format::{Role, SlotStatus, VaultHeader};
use crate::keyfile::KeyFile;
use crate::usb::{spawn_removal_watcher, KeyPresence};
use crate::vault::{inspect_backup, restore_backup, LockedVault};

fn unlock1(env: &Env, vid: &[u8; 16], pw: &str) -> crate::Result<Session> {
    LockedVault::open(&env.vault)?.unlock_with_usb(&KeyFile::path_for(&env.usb1, vid), pw)
}

fn raw_header(env: &Env) -> VaultHeader {
    let c = Connection::open(&env.vault).unwrap();
    let v: Vec<u8> = c.query_row("SELECT v FROM meta WHERE k='header'", [], |r| r.get(0)).unwrap();
    serde_json::from_slice(&v).unwrap()
}

fn write_raw_header(env: &Env, h: &VaultHeader) {
    let c = Connection::open(&env.vault).unwrap();
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![serde_json::to_vec(h).unwrap()]).unwrap();
}

// ------------------------------------------------------------ creation & unlock

#[test]
fn create_then_unlock_with_master_usb() {
    let env = Env::new();
    let (mut s, _code) = create(&env);
    let id = s.add_entry(sample_entry("Synthetic Bank", SECRET)).unwrap();
    let vid = s.vault_id();
    s.lock();
    let s = unlock1(&env, &vid, PW).unwrap();
    assert_eq!(s.get_entry(&id).unwrap().data.password, SECRET);
    assert_eq!(s.devices().iter().filter(|d| d.status == SlotStatus::Active).count(), 2);
}

#[test]
fn wrong_passphrase_is_rejected_generically() {
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    assert!(matches!(unlock1(&env, &vid, "wrong synthetic passphrase"), Err(VaultError::AuthenticationFailed)));
}

#[test]
fn forged_key_file_with_valid_slot_id_is_rejected() {
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    let path = KeyFile::path_for(&env.usb1, &vid);
    let real = KeyFile::read(&path).unwrap();
    let forged = KeyFile { vault_id: real.vault_id, slot_id: real.slot_id, role: real.role, sk: crate::crypto::random_key(), seen_generation: 0 };
    let fake_root = env.root.join("fake");
    forged.write_to_usb(&fake_root, false).unwrap();
    let r = LockedVault::open(&env.vault).unwrap().unlock_with_usb(&KeyFile::path_for(&fake_root, &vid), PW);
    assert!(matches!(r, Err(VaultError::AuthenticationFailed)));
}

#[test]
fn key_file_from_other_vault_is_rejected() {
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    let other = KeyFile::generate([9; 16], Role::Master);
    let p = other.write_to_usb(&env.root.join("other"), false).unwrap();
    let r = LockedVault::open(&env.vault).unwrap().unlock_with_usb(&p, PW);
    assert!(matches!(r, Err(VaultError::KeyFileVaultMismatch)));
    let _ = vid;
}

#[test]
fn weak_passphrase_is_refused_at_creation() {
    let env = Env::new();
    let r = create_vault(CreateOptions {
        path: &env.vault,
        passphrase: "short",
        master_usb_root: &env.usb1,
        master_label: "x",
        kdf: KdfPolicy::insecure_for_tests(),
    });
    assert!(matches!(r, Err(VaultError::WeakPassphrase(_))));
    assert!(!env.vault.exists());
}

// ------------------------------------------------------------ multiple USB keys

#[test]
fn backup_usb_unlocks_independently() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02").unwrap();
    s.add_entry(sample_entry("Synthetic Mail", SECRET)).unwrap();
    drop(s);
    // Master USB "lost": remove it entirely.
    std::fs::remove_dir_all(&env.usb1).unwrap();
    let s = LockedVault::open(&env.vault).unwrap().unlock_with_usb(&KeyFile::path_for(&env.usb2, &vid), PW).unwrap();
    assert_eq!(s.list_entries().unwrap().len(), 1);
}

#[test]
fn enrolling_wrong_passphrase_or_duplicate_drive_fails() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    assert!(matches!(s.enroll_usb("not the passphrase!!", &env.usb2, Role::Backup, "x"), Err(VaultError::AuthenticationFailed)));
    assert!(matches!(s.enroll_usb(PW, &env.usb1, Role::Backup, "x"), Err(VaultError::KeyFileExists)));
}

#[test]
fn cloned_key_file_unlocks_identically() {
    // Documented limitation: ordinary USB storage is copyable and a clone
    // cannot be distinguished from the original.
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    let clone_root = env.root.join("clone");
    std::fs::create_dir_all(clone_root.join("DUOVERROU")).unwrap();
    std::fs::copy(KeyFile::path_for(&env.usb1, &vid), KeyFile::path_for(&clone_root, &vid)).unwrap();
    assert!(LockedVault::open(&env.vault).unwrap().unlock_with_usb(&KeyFile::path_for(&clone_root, &vid), PW).is_ok());
}

// ------------------------------------------------------------ revocation

#[test]
fn revoked_slot_cannot_unlock_and_old_vek_cannot_read_new_data() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let dev2 = s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02").unwrap();
    s.add_entry(sample_entry("Old entry", SECRET)).unwrap();

    // Attacker (holder of USB 02) keeps a copy of the vault and their key.
    let attacker_copy = env.root.join("attacker.dvdb");
    std::fs::copy(&env.vault, &attacker_copy).unwrap();
    let key2 = KeyFile::path_for(&env.usb2, &vid);
    let old_session = LockedVault::open(&attacker_copy).unwrap().unlock_with_usb(&key2, PW).unwrap();
    let old_k_rec = old_session.test_k_rec();
    drop(old_session);

    s.revoke(PW, &dev2.slot_id).unwrap();
    let new_id = s.add_entry(sample_entry("New entry", SECRET)).unwrap();
    drop(s);

    // 1. Revoked key no longer opens the live vault.
    assert!(matches!(LockedVault::open(&env.vault).unwrap().unlock_with_usb(&key2, PW), Err(VaultError::SlotRevoked)));
    // 2. Old VEK-derived keys cannot decrypt any record in the rotated vault.
    let conn = Connection::open(&env.vault).unwrap();
    let rid: [u8; 16] = hex::decode(&new_id).unwrap().try_into().unwrap();
    let r = super::super::vault::tests_support::get_record(&conn, &vid, &old_k_rec, &rid);
    assert!(matches!(r, Err(VaultError::RecordTampered)));
    // 3. Revoked slot envelope erased from header.
    let h = raw_header(&env);
    let slot = h.slots.iter().find(|x| hex::encode(x.slot_id) == dev2.slot_id).unwrap();
    assert!(slot.ct.is_empty() && slot.enc.is_empty());
    // 4. Master still works and sees both entries.
    let s = unlock1(&env, &vid, PW).unwrap();
    assert_eq!(s.list_entries().unwrap().len(), 2);
}

#[test]
fn revocation_policies() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let current = s.devices().into_iter().find(|d| d.is_current).unwrap();
    assert!(matches!(s.revoke(PW, &current.slot_id), Err(VaultError::PolicyViolation(_))));
    let rec = s.devices().into_iter().find(|d| d.role == Role::RecoveryCode).unwrap();
    // Revoking the recovery code with another USB present is allowed.
    s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02").unwrap();
    assert!(matches!(s.revoke("wrong passphrase!!!", &rec.slot_id), Err(VaultError::AuthenticationFailed)));
    s.revoke(PW, &rec.slot_id).unwrap();
}

// ------------------------------------------------------------ tampering

#[test]
fn header_tampering_is_detected() {
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    let orig = raw_header(&env);

    let mut h = orig.clone();
    h.generation += 5;
    write_raw_header(&env, &h);
    assert!(matches!(unlock1(&env, &vid, PW), Err(VaultError::HeaderTampered)));

    let mut h = orig.clone();
    h.slots.retain(|s| s.role != Role::RecoveryCode); // silently drop recovery slot
    write_raw_header(&env, &h);
    assert!(matches!(unlock1(&env, &vid, PW), Err(VaultError::HeaderTampered)));

    let mut h = orig.clone();
    h.slots[0].ct[3] ^= 1;
    write_raw_header(&env, &h);
    assert!(matches!(unlock1(&env, &vid, PW), Err(VaultError::AuthenticationFailed)));

    let mut h = orig.clone();
    h.kdf.m_kib = u32::MAX;
    write_raw_header(&env, &h);
    assert!(matches!(unlock1(&env, &vid, PW), Err(VaultError::KdfParamsOutOfRange)));

    write_raw_header(&env, &orig);
    assert!(unlock1(&env, &vid, PW).is_ok());
}

#[test]
fn record_tampering_and_swapping_are_detected() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let a = s.add_entry(sample_entry("A", "synthetic-A-password-1")).unwrap();
    let b = s.add_entry(sample_entry("B", "synthetic-B-password-2")).unwrap();
    let conn = Connection::open(&env.vault).unwrap();
    let ida = hex::decode(&a).unwrap();
    let idb = hex::decode(&b).unwrap();
    let get = |id: &[u8]| -> (Vec<u8>, Vec<u8>) {
        conn.query_row("SELECT nonce, ct FROM records WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    };
    let (na, ca) = get(&ida);
    let (nb, cb) = get(&idb);
    // Swap B's ciphertext into A's row.
    conn.execute("UPDATE records SET nonce=?1, ct=?2 WHERE id=?3", params![nb, cb, ida]).unwrap();
    assert!(matches!(s.get_entry(&a), Err(VaultError::RecordTampered)));
    // Bit flip.
    let mut bad = ca.clone();
    bad[5] ^= 0x80;
    conn.execute("UPDATE records SET nonce=?1, ct=?2 WHERE id=?3", params![na, bad, ida]).unwrap();
    assert!(matches!(s.get_entry(&a), Err(VaultError::RecordTampered)));
    conn.execute("UPDATE records SET nonce=?1, ct=?2 WHERE id=?3", params![na, ca, ida]).unwrap();
    assert!(s.get_entry(&a).is_ok());
}

#[test]
fn no_plaintext_on_disk() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let mut e = sample_entry("SyntheticUniqueTitleQ7", SECRET);
    e.notes = "SyntheticUniqueNoteW3".into();
    s.add_entry(e).unwrap();
    s.enroll_usb(PW, &env.usb3, Role::RecoveryUsb, "USB 03").unwrap();
    drop(s);
    let mut files = vec![env.vault.clone()];
    files.extend(std::fs::read_dir(env.usb3.join("DUOVERROU")).unwrap().map(|e| e.unwrap().path()));
    for f in files {
        let bytes = std::fs::read(&f).unwrap();
        for needle in [SECRET, "SyntheticUniqueTitleQ7", "SyntheticUniqueNoteW3", "accounts.example.test", PW] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle} found in {f:?}");
        }
    }
}

// ------------------------------------------------------------ passphrase & recovery

#[test]
fn passphrase_change_rotates_and_reseals_absent_usbs() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02").unwrap();
    assert!(s.change_passphrase(Some("wrong passphrase!!!"), PW2, &KdfPolicy::insecure_for_tests()).is_err());
    s.change_passphrase(Some(PW), PW2, &KdfPolicy::insecure_for_tests()).unwrap();
    drop(s);
    assert!(unlock1(&env, &vid, PW).is_err());
    assert!(unlock1(&env, &vid, PW2).is_ok());
    // USB 02 was not "inserted" during the change but works with the new passphrase.
    let lv = LockedVault::open(&env.vault).unwrap();
    assert!(lv.unlock_with_usb(&KeyFile::path_for(&env.usb2, &vid), PW2).is_ok());
}

#[test]
fn recovery_code_unlock_and_passphrase_reset() {
    let env = Env::new();
    let (mut s, code) = create(&env);
    let vid = s.vault_id();
    s.add_entry(sample_entry("Synthetic", SECRET)).unwrap();
    drop(s);
    // Passphrase forgotten.
    let shown = code.display();
    let mut s = LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code(&shown).unwrap();
    assert_eq!(s.list_entries().unwrap().len(), 1);
    s.change_passphrase(None, PW2, &KdfPolicy::insecure_for_tests()).unwrap();
    drop(s);
    assert!(unlock1(&env, &vid, PW2).is_ok());
    assert!(LockedVault::open(&env.vault).unwrap().unlock_with_recovery_code("DVR1-AAAAA").is_err());
}

#[test]
fn rotate_recovery_code_invalidates_old_code() {
    let env = Env::new();
    let (mut s, old) = create(&env);
    let new = s.rotate_recovery_code(PW).unwrap();
    drop(s);
    let lv = LockedVault::open(&env.vault).unwrap();
    assert!(lv.unlock_with_recovery_code(&old.display()).is_err());
    assert!(lv.unlock_with_recovery_code(&new.display()).is_ok());
}

#[test]
fn restore_from_recovery_usb_on_clean_machine() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.add_entry(sample_entry("Synthetic", SECRET)).unwrap();
    s.enroll_usb(PW, &env.usb3, Role::RecoveryUsb, "USB 03").unwrap();
    drop(s);
    // Computer destroyed, master USB lost.
    std::fs::remove_dir_all(env.root.join("pc")).unwrap();
    std::fs::remove_dir_all(&env.usb1).unwrap();
    let backup = KeyFile::backup_path_for(&env.usb3, &vid);
    let info = inspect_backup(&backup).unwrap();
    assert_eq!(info.vault_id, hex::encode(vid));
    let new_pc = env.root.join("newpc").join("vault.dvdb");
    let lv = restore_backup(&backup, &new_pc).unwrap();
    let s = lv.unlock_with_usb(&KeyFile::path_for(&env.usb3, &vid), PW).unwrap();
    assert_eq!(s.get_entry(&s.list_entries().unwrap()[0].id).unwrap().data.password, SECRET);
}

#[test]
fn folder_backup_roundtrip_and_no_plaintext() {
    // Simulates a cloud sync folder (OneDrive/Dropbox): backup there, PC wiped,
    // restore from the folder, unlock with a USB key.
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.add_entry(sample_entry("SyntheticCloudTitleK2", SECRET)).unwrap();
    let cloud = env.root.join("cloud");
    assert!(s.write_backup_to_folder(&cloud).is_err(), "must not create missing folders");
    std::fs::create_dir_all(&cloud).unwrap();
    let path = s.write_backup_to_folder(&cloud).unwrap();
    assert_eq!(path.file_name().unwrap().to_string_lossy(), Session::folder_backup_name(&vid));
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    for needle in [SECRET, "SyntheticCloudTitleK2", PW] {
        assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
    }
    std::fs::remove_dir_all(env.root.join("pc")).unwrap();
    let lv = restore_backup(&path, &env.vault).unwrap();
    let s = lv.unlock_with_usb(&KeyFile::path_for(&env.usb1, &vid), PW).unwrap();
    assert_eq!(s.list_entries().unwrap()[0].title, "SyntheticCloudTitleK2");
}

#[test]
fn restore_backup_then_recovery_code() {
    let env = Env::new();
    let (mut s, code) = create(&env);
    let vid = s.vault_id();
    s.enroll_usb(PW, &env.usb3, Role::RecoveryUsb, "USB 03").unwrap();
    drop(s);
    let new_pc = env.root.join("newpc").join("vault.dvdb");
    let lv = restore_backup(&KeyFile::backup_path_for(&env.usb3, &vid), &new_pc).unwrap();
    let mut s = lv.unlock_with_recovery_code(&code.display()).unwrap();
    s.change_passphrase(None, PW2, &KdfPolicy::insecure_for_tests()).unwrap();
    assert!(restore_backup(&KeyFile::backup_path_for(&env.usb3, &vid), &new_pc).is_err());
}

// ------------------------------------------------------------ entries

#[test]
fn entry_update_history_reuse_and_delete() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let a = s.add_entry(sample_entry("A", "shared-synthetic-password-9x")).unwrap();
    let b = s.add_entry(sample_entry("B", "shared-synthetic-password-9x")).unwrap();
    s.add_entry(sample_entry("C", "password123")).unwrap();
    let r = s.security_report().unwrap();
    assert_eq!((r.total, r.reused, r.weak), (3, 2, 1));
    s.update_entry(&a, sample_entry("A", "brand-new-synthetic-pw-7Q")).unwrap();
    let e = s.get_entry(&a).unwrap();
    assert_eq!(e.password_history.len(), 1);
    assert_eq!(e.password_history[0].password, "shared-synthetic-password-9x");
    s.delete_entry(&b).unwrap();
    assert!(matches!(s.get_entry(&b), Err(VaultError::NotFound)));
    assert!(matches!(s.get_entry(&"00".repeat(16)), Err(VaultError::NotFound)));
}

// ------------------------------------------------------------ removal locking

#[test]
fn removal_watcher_fires_on_removal_and_modification() {
    for modify in [false, true] {
        let env = Env::new();
        let (s, _) = create(&env);
        let key = env.key1(&s);
        let presence = KeyPresence::capture(&key).unwrap();
        assert!(presence.is_intact());
        let fired = Arc::new(AtomicBool::new(false));
        let f2 = fired.clone();
        let session = Arc::new(std::sync::Mutex::new(Some(s)));
        let s2 = session.clone();
        let h = spawn_removal_watcher(presence, Duration::from_millis(20), Arc::new(AtomicBool::new(false)), move || {
            s2.lock().unwrap().take(); // lock = drop session (zeroizes keys)
            f2.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(80));
        assert!(!fired.load(Ordering::SeqCst));
        if modify {
            let mut b = std::fs::read(&key).unwrap();
            b[50] ^= 1;
            std::fs::write(&key, b).unwrap();
        } else {
            std::fs::remove_file(&key).unwrap();
        }
        let start = Instant::now();
        while !fired.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(10));
        }
        h.join().unwrap();
        assert!(fired.load(Ordering::SeqCst));
        assert!(session.lock().unwrap().is_none(), "session must be locked");
    }
}

#[test]
fn watcher_stop_flag_does_not_lock() {
    let env = Env::new();
    let (s, _) = create(&env);
    let stop = Arc::new(AtomicBool::new(false));
    let fired = Arc::new(AtomicBool::new(false));
    let f2 = fired.clone();
    let h = spawn_removal_watcher(KeyPresence::capture(&env.key1(&s)).unwrap(), Duration::from_millis(10), stop.clone(), move || f2.store(true, Ordering::SeqCst));
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
    assert!(!fired.load(Ordering::SeqCst));
}
