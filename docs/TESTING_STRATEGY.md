# DuoVerrou — Testing Strategy & Test Plan

## 1. Layers

| Layer | Tooling | Location | Runs |
|---|---|---|---|
| Known-answer tests (SHA-256, HKDF RFC 5869, HMAC RFC 4231) | `cargo test` | `crates/duoverrou-core/src/tests/primitives.rs` | every build |
| Format regression vectors (subkey derivation) | `cargo test` | same | every build |
| Property-based tests (AEAD round-trip & bit-flip, parsers never panic, generator) | `proptest` | same | every build |
| Security scenario tests (attacks & recovery) | `cargo test` | `src/tests/vault_tests.rs` | every build |
| Desktop backend unit tests (domain normalisation) | `cargo test -p duoverrou-desktop` | `apps/desktop/src-tauri/src/commands.rs` | every build |
| Type checking | `tsc --noEmit` | `apps/desktop` | every build |
| Fuzzing (key file, header JSON, recovery code) | `cargo-fuzz` | `fuzz/` (M3) | nightly |
| Manual GUI + real hardware | checklist §3 | — | each release |

Run everything:
```powershell
cargo test --workspace
cd apps/desktop; npm run build
```

## 2. Security scenario coverage (automated)

| Scenario | Test |
|---|---|
| Create & unlock | `create_then_unlock_with_master_usb` |
| Wrong passphrase (generic error) | `wrong_passphrase_is_rejected_generically` |
| Forged key file reusing slot id | `forged_key_file_with_valid_slot_id_is_rejected` |
| Key from another vault | `key_file_from_other_vault_is_rejected` |
| Weak passphrase refused | `weak_passphrase_is_refused_at_creation` |
| Backup USB independent unlock | `backup_usb_unlocks_independently` |
| Enrol with wrong passphrase / duplicate drive | `enrolling_wrong_passphrase_or_duplicate_drive_fails` |
| Cloned key works (documents limitation) | `cloned_key_file_unlocks_identically` |
| Revocation + old VEK useless on new data | `revoked_slot_cannot_unlock_and_old_vek_cannot_read_new_data` |
| Revocation safety policies | `revocation_policies` |
| Header tampering (generation, dropped slot, ciphertext, KDF DoS) | `header_tampering_is_detected` |
| Record bit-flip & swap | `record_tampering_and_swapping_are_detected` |
| No plaintext on disk / on USB backup | `no_plaintext_on_disk` |
| Passphrase change re-seals absent USBs | `passphrase_change_rotates_and_reseals_absent_usbs` |
| Recovery code + passphrase reset | `recovery_code_unlock_and_passphrase_reset` |
| Recovery code rotation | `rotate_recovery_code_invalidates_old_code` |
| Clean-machine restore with recovery USB | `restore_from_recovery_usb_on_clean_machine` |
| Restore + recovery code | `restore_backup_then_recovery_code` |
| Entry history / reuse / weak / delete | `entry_update_history_reuse_and_delete` |
| USB removal & modification lock | `removal_watcher_fires_on_removal_and_modification` |
| Watcher shutdown | `watcher_stop_flag_does_not_lock` |

USB drives are simulated with temp directories in automated tests (key-file logic is filesystem-agnostic). Real hardware is covered manually.

## 3. Manual release test plan (real hardware, release build)

1. Fresh Windows user profile; install; create vault on a FAT32 USB stick. Record unlock time.
2. Remove USB while unlocked → lock screen within 1 s with "USB key was removed".
3. Win + L → vault locked on return. Sleep/resume → locked.
4. Inactivity (1 min setting) → locked.
5. Enrol backup USB (exFAT) and recovery USB (NTFS); unlock with each.
6. Revoke backup USB without it inserted → cannot unlock with it afterwards.
7. Forget-passphrase flow with recovery code; set new passphrase; old fails, new works with both USBs.
8. Second clean PC: restore from recovery USB; unlock with recovery USB; then with recovery code.
9. Corrupt key file (hex edit) → "corrupted" message, no crash.
10. Inspect `%APPDATA%\app.duoverrou.desktop\vault.dvdb` and USB files for synthetic test strings (must be absent).

## 4. Rules

- A failing security test blocks merge. Never `#[ignore]` a security test without a decision-log entry.
- Synthetic credentials only; no real passwords in tests, fixtures or demo data.

## 5. GUI verification log

**2026-11-24: dev build, simulated drives** (`DUOVERROU_DEV_SIMULATED_USB`), driven end-to-end on Windows 11. Verified:

- Onboarding: drive detection, passphrase strength meter, no-backdoor acknowledgement, vault creation (in-app Argon2id calibration: 512 MiB, t = 17, p = 4).
- Recovery code display, and confirmation by re-typing its groups.
- Synthetic demo data (development builds only): 12 entries, with weak and reused passwords flagged correctly.
- Timed password reveal with countdown.
- Backup USB enrolment with passphrase confirmation.
- **Removal lock**: moving the master key file away locked the vault immediately ("USB key was removed").
- Wrong passphrase gives the generic error; unlocking with the backup key works.
- Revoking the absent master key rotates the VEK; the revoked key is then refused ("This USB key has been revoked").
- Recovery-code unlock (lowercase with spaces) works; all records survived rotation; a critical warning is shown.
- Security Center, Email Identities, Backups & Recovery and Settings all render with live data.

Bugs found and fixed:
- Revoked key files were offered as unlock options. The drive list now reports `key_status` from the public header.
- The checkbox label layout was broken.

Not yet done: real USB hardware, a release build, the Windows lock / sleep triggers (implemented, not exercised), and a clean second PC.

**2026-11-24: automatic backups** (dev build, simulated drives):
- Enrolling backup stick USB-B wrote its backup within seconds ("Up to date"). The master key showed "Not used for backups" (the default).
- USB-B was unplugged, the vault changed, and USB-B was plugged back in. The backup refreshed about 1 s later (20 KB → 28 KB, matching the vault).
- The cloud-folder section appears, and the OneDrive suggestion was detected (not clicked, to keep test data out of the real cloud). The native folder picker opens and cancels cleanly.
- **Not verified in the GUI:** adding a folder through the picker (the automation cannot type into it). The folder write and restore are covered by `folder_backup_roundtrip_and_no_plaintext`.

**2026-11-24: decentralized backups** (dev build, simulated USB, fake Syncthing config via `DUOVERROU_DEV_SYNCTHING_CONFIG`):
- "USB sticks + online copies" shows the **Decentralized — your own devices** group first. It detected the Syncthing folder and showed the Send Only / Receive Only safety tip.
- Clicking "Use Syncthing · DuoVerrou Backups" added the folder ("1 of 5"), immediately wrote `DUOVERROU-<id>.dvbackup` and showed "Up to date". This was also the first GUI test of adding a folder.
- The backup file contains no plaintext passphrase.
- Parser unit tests cover labels, `~` paths, XML entities, folder types and malformed input.
- **Not tested:** a real Syncthing install syncing between two devices.

**2026-11-24: rollback protection** (dev build, simulated drives, synthetic data):
- Created a vault on KeyA, enrolled KeyB as backup, saved a copy of `vault.dvdb` (version 2), then added 12 synthetic accounts (version 14; both keys pinned at 14).
- Replaced `vault.dvdb` with the old copy and unlocked with KeyA. The app showed **"This vault is older than expected"** (key saw version 14, PC has version 2) and offered KeyB's backup as a newer copy. "Use this copy" switched files (the old one was kept as `vault.replaced-<time>.dvdb`); unlocking showed all 12 accounts.
- Rolled back again and unlocked with the **recovery code** (no pin). The red alarm **"A newer copy of your vault exists"** appeared on every page, and KeyB's version-14 backup was not overwritten.
- "Switch to the newer copy…" listed KeyB. "Keep this PC's version" (passphrase) cleared the alarm. The version-14 backup was renamed to `*.kept-g14.dvbackup`, a new version-15 backup was written, and the KeyA pin rose to 15.
- Bug found and fixed: the dashboard's warning card stayed stale after "Keep"; the page now reloads after a decision.
- **Not tested on real hardware:** pin rewrites on a physical FAT32/exFAT stick during the 250 ms removal watch (covered by `pin_only_rises_and_does_not_trip_the_removal_watcher` on a normal filesystem).

### Leak check and bundled Syncthing (2026-11-25)
- Unit: SHA-1 vector, range parsing (padding ignored), changed passwords drop the breach flag, device-ID normalization, base64 vectors, loopback-only GUI address.
- Network (ignored by default, `cargo test -- --ignored` in `apps/desktop/src-tauri`): `live_lookup` (textbook leaked password found, random one not); `two_instances_pair_and_sync_a_backup` (two private Syncthing instances pair and a synthetic backup arrives in ~20 s); `autostart_entry_round_trip` (sign-in entry written, quoted, removed).
- **Not tested:** the new screens in the GUI (the user's own DuoVerrou window was open), a phone, two physical PCs, NAT traversal, the installer with the bundled binary on a clean PC.

### Security audit regression tests (2026-12-01)
`crates/duoverrou-core/src/tests/audit_tests.rs`:
- `repeated_rotations_never_make_the_vault_unopenable` (DV-01; failed before the fix with `UnsupportedFormat`).
- `absurd_generation_from_a_forged_backup_or_pin_is_refused` (DV-02; panicked on overflow before the fix).
- `unlock_refuses_kdf_parameters_beyond_what_duoverrou_ever_creates` (DV-03; failed before the fix).
- `record_from_another_vault_is_rejected`, `truncated_backups_never_yield_wrong_data`.
- Property tests: `mutated_header_never_unlocks` (any single-byte header change), `wrong_passphrase_never_unlocks`, `random_recovery_code_never_unlocks`.

Desktop (ignored, network): `two_instances_pair_and_sync_a_backup` now also proves that an anonymous local client holding the GUI's CSRF token is refused (DV-08); `autostart_entry_round_trip` proves the sign-in entry goes through DuoVerrou's hash check (DV-05). Manually verified: a tampered syncthing.exe is refused by `--start-sync`.

Not done: coverage-guided fuzzing (`cargo fuzz` needs a nightly toolchain with sanitizers; property tests cover the same parsers with random input), physical USB tests, multi-user Windows test of the GUI password.

### Second audit pass (2026-12-01)
`crates/duoverrou-core/src/tests/audit2_tests.rs`: stale-session writes refused (DV-11, failed before: entries became undecryptable), failed rotation is atomic, junction on the USB key folder refused (DV-13), planted file link not followed (skips without link privilege), trigger/view files refused (DV-12), oversized header refused (DV-14), RFC 9180 A.2.1 and A.2.2 vectors. Live: a second app launch exits by itself (single instance).
