//! Second audit pass (2026-12-01): concurrency, interrupted rotation,
//! malicious USB links, booby-trapped vault/backup files, RFC 9180 vectors.
//! Synthetic data only.

use rusqlite::{params, Connection};

use super::*;
use crate::error::VaultError;
use crate::format::{Role, SlotStatus};
use crate::keyfile::KeyFile;
use crate::vault::LockedVault;

fn unlock(env: &Env, vid: &[u8; 16]) -> crate::Result<Session> {
    LockedVault::open(&env.vault)?.unlock_with_usb(&KeyFile::path_for(&env.usb1, vid), PW)
}

// ------------------------------------------------------------------ concurrency

/// Scenario 13: two sessions on the same vault file (e.g. DuoVerrou started
/// twice). One rotates the vault key; the other, still holding the old key,
/// then writes. That write must be refused: accepting it would put back the
/// old key slots over records already re-encrypted with the new key, making
/// every entry unreadable.
#[test]
fn stale_session_cannot_overwrite_a_newer_vault() {
    let env = Env::new();
    let (mut a, _) = create(&env);
    let vid = a.vault_id();
    let first = a.add_entry(sample_entry("Synthetic Bank", SECRET)).unwrap();
    let mut b = unlock(&env, &vid).unwrap();

    a.rotate_recovery_code(PW).unwrap(); // new VEK, every record re-encrypted
    let r = b.add_entry(sample_entry("Written by the stale session", SECRET));
    assert!(matches!(r, Err(VaultError::ConcurrentModification)), "stale write must be refused");
    drop((a, b));

    let s = unlock(&env, &vid).expect("vault still opens");
    assert_eq!(s.get_entry(&first).unwrap().data.password, SECRET, "no entry was lost");
    assert_eq!(s.list_entries().unwrap().len(), 1);
}

/// Same, without key rotation: a stale session must not silently overwrite
/// the header written by another session (lost update).
#[test]
fn stale_session_ordinary_write_is_refused_and_can_retry_after_reopen() {
    let env = Env::new();
    let (mut a, _) = create(&env);
    let vid = a.vault_id();
    let mut b = unlock(&env, &vid).unwrap();
    a.add_entry(sample_entry("From A", SECRET)).unwrap();
    assert!(matches!(b.add_entry(sample_entry("From B", SECRET)), Err(VaultError::ConcurrentModification)));
    drop(b);
    let mut b = unlock(&env, &vid).unwrap();
    b.add_entry(sample_entry("From B", SECRET)).unwrap();
    drop((a, b));
    assert_eq!(unlock(&env, &vid).unwrap().list_entries().unwrap().len(), 2);
}

// ------------------------------------------------------------------ interrupted rotation

/// Scenario 12: a rotation that fails half-way (here: one record cannot be
/// decrypted) must leave the vault exactly as it was: same generation, same
/// slots, every other entry readable, the revoked device still active.
#[test]
fn failed_rotation_leaves_the_vault_untouched() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let good = s.add_entry(sample_entry("Good entry", SECRET)).unwrap();
    let bad = s.add_entry(sample_entry("Damaged entry", SECRET)).unwrap();
    let backup = s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02 (synthetic)").unwrap();
    let gen_before = s.generation();
    drop(s);

    // Damage one record's ciphertext (nonce unchanged, so the vault still opens).
    let c = Connection::open(&env.vault).unwrap();
    c.execute("UPDATE records SET ct = substr(ct, 1, length(ct) - 1) || x'00' WHERE id = ?1", params![hex::decode(&bad).unwrap()]).unwrap();
    drop(c);

    let mut s = unlock(&env, &vid).unwrap();
    assert!(s.revoke(PW, &backup.slot_id).is_err(), "rotation cannot finish");
    drop(s);

    let lv = LockedVault::open(&env.vault).unwrap();
    assert_eq!(lv.header().generation, gen_before, "the failed rotation changed nothing");
    let slot: [u8; 16] = hex::decode(&backup.slot_id).unwrap().try_into().unwrap();
    assert_eq!(lv.header().slot(&slot).unwrap().status, SlotStatus::Active);
    let s = lv.unlock_with_usb(&KeyFile::path_for(&env.usb2, &vid), PW).expect("the backup key still works");
    assert_eq!(s.get_entry(&good).unwrap().data.password, SECRET);
}

// ------------------------------------------------------------------ malicious USB layout

fn try_symlink_file(target: &std::path::Path, link: &std::path::Path) -> bool {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

/// Scenario 6: a malicious USB stick holds a link named like DuoVerrou's
/// temporary key file, pointing at one of the user's files. Writing a key
/// must never follow it (it would overwrite the user's file with key bytes).
/// Ignored by default: creating a file symlink needs Developer Mode or admin
/// on Windows. Run with `cargo test -- --ignored` on such an account; it
/// FAILS (instead of silently passing) if the link cannot be created.
#[test]
#[ignore = "needs symlink privilege (Developer Mode or admin)"]
fn key_write_never_follows_a_planted_link() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let victim = env.root.join("victim-document.txt");
    std::fs::write(&victim, b"SYNTHETIC user document").unwrap();
    let dir = env.usb2.join(crate::keyfile::KEY_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let tmp_link = KeyFile::path_for(&env.usb2, &vid).with_extension("dvkey.tmp");
    assert!(try_symlink_file(&victim, &tmp_link), "cannot create a symbolic link on this account: the test did not run");
    let _ = s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02 (synthetic)");
    assert_eq!(std::fs::read(&victim).unwrap(), b"SYNTHETIC user document", "user file must not be overwritten");
}

/// A key or backup directory that is itself a link/junction elsewhere is refused.
#[test]
fn key_directory_that_is_a_link_is_refused() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let elsewhere = env.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let link = env.usb2.join(crate::keyfile::KEY_DIR);
    #[cfg(windows)]
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&elsewhere)
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(not(windows))]
    let made = std::os::unix::fs::symlink(&elsewhere, &link).is_ok();
    // Junctions need no special privilege: if one cannot be made, fail
    // loudly rather than report a test that never ran as passed.
    assert!(made, "could not create a directory junction: the test did not run");
    assert!(s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02 (synthetic)").is_err());
    assert!(s.write_backup(&env.usb2).is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0, "nothing written through the junction");
}

// ------------------------------------------------------------------ booby-trapped files

/// Scenario 5/11: a backup or vault file carrying SQL triggers or views (which
/// would run attacker-chosen SQL whenever DuoVerrou writes) is refused before
/// anything else happens.
#[test]
fn vault_files_with_triggers_or_views_are_refused() {
    let env = Env::new();
    let (s, _) = create(&env);
    drop(s);
    let trapped = env.root.join("trapped.dvbackup");
    std::fs::copy(&env.vault, &trapped).unwrap();
    let c = Connection::open(&trapped).unwrap();
    c.execute_batch("CREATE TRIGGER wipe AFTER INSERT ON records BEGIN DELETE FROM records; END;").unwrap();
    drop(c);
    assert!(LockedVault::open(&trapped).is_err(), "trigger must be refused");

    let viewed = env.root.join("view.dvbackup");
    std::fs::copy(&env.vault, &viewed).unwrap();
    let c = Connection::open(&viewed).unwrap();
    c.execute_batch("ALTER TABLE records RENAME TO r2; CREATE VIEW records AS SELECT * FROM r2;").unwrap();
    drop(c);
    assert!(LockedVault::open(&viewed).is_err(), "view must be refused");
}

/// An oversized header (e.g. on a malicious USB stick, read automatically
/// while the drive list refreshes) is refused without loading it. Uses a
/// *valid* header padded with whitespace, which parsed fine before the cap
/// existed, so this test really proves the cap (audit review of DV-14).
#[test]
fn oversized_header_is_refused() {
    let env = Env::new();
    let (s, _) = create(&env);
    drop(s);
    let c = Connection::open(&env.vault).unwrap();
    let raw: Vec<u8> = c.query_row("SELECT v FROM meta WHERE k='header'", [], |r| r.get(0)).unwrap();
    let pad = |n: usize| {
        let mut v = raw.clone();
        v.extend(std::iter::repeat(b' ').take(n));
        v
    };
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![pad(512 * 1024)]).unwrap();
    assert!(LockedVault::open(&env.vault).is_ok(), "a padded but small header is still valid");
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![pad(1100 * 1024)]).unwrap();
    drop(c);
    assert!(matches!(LockedVault::open(&env.vault), Err(VaultError::UnsupportedFormat)));
}

// ------------------------------------------------------------------ RFC 9180 vectors

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
/// ChaCha20Poly1305, Base mode — exactly the suite DuoVerrou uses. Checks
/// our X25519 public-key derivation and our `hpke_open` wrapper (Base mode,
/// as used by the recovery-code slot) against the published vector.
#[test]
fn rfc9180_a21_base_mode_vector() {
    let sk_r: [u8; 32] = h("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb").try_into().unwrap();
    assert_eq!(crate::crypto::x25519_public(&sk_r).unwrap().to_vec(), h("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"));
    let pt = crate::crypto::hpke_open(
        &sk_r,
        None,
        &h("4f6465206f6e2061204772656369616e2055726e"),
        &h("436f756e742d30"),
        &h("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"),
        &h("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"),
    )
    .unwrap();
    assert_eq!(pt.as_slice(), h("4265617574792069732074727574682c20747275746820626561757479"));
}

/// RFC 9180 Appendix A.2.2: same suite, PSK mode (used by DuoVerrou's USB
/// slots). Run at library level because the vector has its own psk_id.
#[test]
fn rfc9180_a22_psk_mode_vector() {
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{Deserializable, OpModeR, PskBundle};
    type Kem = X25519HkdfSha256;
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&h("77d114e0212be51cb1d76fa99dd41cfd4d0166b08caa09074430a6c59ef17879")).unwrap();
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&h("2261299c3f40a9afc133b969a97f05e95be2c514e54f3de26cbe5644ac735b04")).unwrap();
    let (psk, psk_id) = (h("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"), h("456e6e796e20447572696e206172616e204d6f726961"));
    let mode = OpModeR::Psk(PskBundle::new(&psk, &psk_id).unwrap());
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &mode,
        &sk,
        &enc,
        &h("4f6465206f6e2061204772656369616e2055726e"),
        &h("4a177f9c0d6f15cfdf533fb65bf84aecdc6ab16b8b85b4cf65a370e07fc1d78d28fb073214525276f4a89608ff"),
        &h("436f756e742d30"),
    )
    .unwrap();
    assert_eq!(pt, h("4265617574792069732074727574682c20747275746820626561757479"));
    // A wrong PSK must fail.
    let wrong = OpModeR::Psk(PskBundle::new(&[7u8; 32], &psk_id).unwrap());
    assert!(hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(&wrong, &sk, &enc, &h("4f6465206f6e2061204772656369616e2055726e"), &[0u8; 45], &h("436f756e742d30")).is_err());
}


// ------------------------------------------------------------------ third pass (adversarial review)

/// N-03: table definitions are checked, not only names. A CHECK constraint
/// (which made a restored vault impossible to unlock) is refused on open.
#[test]
fn table_definition_traps_are_refused() {
    let env = Env::new();
    let (s, _) = create(&env);
    drop(s);
    for trap in [
        "CHECK (rowid <= 2)",
        "CHECK (length(ct) < 4000)",
    ] {
        let p = env.root.join("trap.dvbackup");
        std::fs::copy(&env.vault, &p).unwrap();
        let c = Connection::open(&p).unwrap();
        c.execute_batch(&format!(
            "CREATE TABLE r2 (id BLOB PRIMARY KEY, nonce BLOB NOT NULL, ct BLOB NOT NULL, {trap});
             INSERT INTO r2 (rowid, id, nonce, ct) SELECT rowid, id, nonce, ct FROM records;
             DROP TABLE records; ALTER TABLE r2 RENAME TO records;"
        ))
        .unwrap();
        drop(c);
        assert!(matches!(LockedVault::open(&p), Err(VaultError::UnsupportedFormat)), "{trap} must be refused");
        std::fs::remove_file(&p).unwrap();
    }
    // The genuine file (and its backups) still open.
    LockedVault::open(&env.vault).unwrap();
}

/// N-04: a record with an absurd size is refused at unlock before it is
/// loaded (previously a 300 MB "nonce" was read and hashed first).
#[test]
fn oversized_or_malformed_records_are_refused_before_loading() {
    let env = Env::new();
    let (s, _) = create(&env);
    let vid = s.vault_id();
    drop(s);
    let c = Connection::open(&env.vault).unwrap();
    c.execute("INSERT INTO records (id, nonce, ct) VALUES (x'00112233445566778899aabbccddeeff', zeroblob(64 * 1024 * 1024), x'00')", []).unwrap();
    drop(c);
    let t = std::time::Instant::now();
    assert!(matches!(unlock(&env, &vid), Err(VaultError::RecordTampered)));
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
}

/// N-02 (core part): a backup copy is only trusted after it has been
/// unlocked with the user's key and passphrase. A copy whose version number
/// was forged (it looks newer) fails this check before anything is replaced.
#[test]
fn forged_newer_copy_fails_verification_genuine_copy_passes() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    s.add_entry(sample_entry("Synthetic", SECRET)).unwrap();
    let folder = env.root.join("cloud");
    std::fs::create_dir_all(&folder).unwrap();
    let genuine = s.write_backup_to_folder(&folder).unwrap();
    let live = s.generation();
    drop(s);
    let forged = env.root.join("forged.dvbackup");
    std::fs::copy(&genuine, &forged).unwrap();
    let c = Connection::open(&forged).unwrap();
    let raw: Vec<u8> = c.query_row("SELECT v FROM meta WHERE k='header'", [], |r| r.get(0)).unwrap();
    let mut h: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    h["generation"] = serde_json::json!(live + 5);
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![serde_json::to_vec(&h).unwrap()]).unwrap();
    drop(c);
    let key = KeyFile::path_for(&env.usb1, &vid);
    let staged = env.root.join("staged.dvdb");
    assert!(crate::vault::stage_verified_copy_usb(&forged, &staged, &key, PW).is_err());
    assert!(!staged.exists(), "nothing left behind");
    crate::vault::stage_verified_copy_usb(&genuine, &staged, &key, PW).unwrap();
    assert!(LockedVault::open(&staged).is_ok());
}

/// Runs everywhere (no privilege needed): an object already sitting at the
/// temporary key name is removed and the key is written fresh (`create_new`),
/// so stale or planted content never ends up in a key file.
#[test]
fn planted_file_at_temporary_key_name_is_replaced() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let dir = env.usb2.join(crate::keyfile::KEY_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let tmp = KeyFile::path_for(&env.usb2, &vid).with_extension("dvkey.tmp");
    std::fs::write(&tmp, vec![0xAAu8; 4096]).unwrap();
    s.enroll_usb(PW, &env.usb2, Role::Backup, "USB 02 (synthetic)").unwrap();
    assert!(!tmp.exists());
    let kf = KeyFile::read(&KeyFile::path_for(&env.usb2, &vid)).unwrap();
    assert_eq!(kf.vault_id, vid);
}
