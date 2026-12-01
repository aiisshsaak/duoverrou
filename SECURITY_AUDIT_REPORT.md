# DuoVerrou — Security Audit Report

- **Date:** 2026-12-01
- **Scope:** whole repository at `ddc451d` plus the fixes in this change: `duoverrou-core`, the Tauri desktop shell, the React UI, backups, bundled Syncthing, dependencies.
- **Method:** source-level review of every key path, a regression test written and run *before* each fix, property-based tests, live tests against the real bundled Syncthing, and `cargo audit` / `npm audit` / `clippy`.

This is an internal audit by the same AI-assisted process that wrote the code. It is not a substitute for an independent third-party audit.

---

## 1. Executive summary

**Overall assessment.** The cryptographic design is sound and conventionally built:
- Argon2id → HPKE (RFC 9180) key slots → random 256-bit VEK → HKDF subkeys → XChaCha20-Poly1305 per record + HMAC header.
- No custom primitives, no keys derived from USB serials, authentication before any sensitive metadata is trusted, constant-time comparisons.
- No defect was found that lets an attacker **read** vault contents without the required factors.

**Defects found and fixed.** The audit found real defects in **availability, robustness and the local trust boundary**:

| ID | Severity | Finding | Status |
|---|---|---|---|
| DV-01 | **P1** | Ordinary use (≈15 recovery-code replacements, or enrol/revoke cycles) made the vault, and every later backup, **permanently unopenable** | Fixed, test |
| DV-02 | P2 | Forged "newer version" numbers (from a backup file or USB pin) could overflow the vault generation and disable rollback detection | Fixed, test |
| DV-03 | P3 | A malicious header could force 4 GiB × 64-pass Argon2 on unlock (memory/time DoS) | Fixed, test |
| DV-04 | P2 | Bundled Syncthing web interface had **no password**: any local process or other Windows user could control it, e.g. share the backup folder with their own device | Fixed, verified live |
| DV-05 | P3 | Windows sign-in start ran syncthing.exe **without the hash check** | Fixed, test |
| DV-06 | P2 | Lock timings, backup destinations and network features could be changed **while the vault was locked** | Fixed |
| DV-07 | P3 | "Use this copy" could roll the vault back to an *older* backup, even while locked | Fixed |
| DV-08 | P3 | A new backup replaced the previous one before being validated and flushed to disk | Fixed (hardening) |
| DV-09 | P3 | Syncthing child inherited handles; UPnP router port mapping enabled | Fixed (hardening) |
| DV-10 | P2 | Vulnerable dependency `curve25519-dalek` 5.0.0 (RUSTSEC-2026-0620) | Fixed (5.1.0) |

No vault format change and no migration were needed. Existing vaults open as before. A vault already over the slot limit (DV-01) now opens and is repaired on its next write.

**Important limitations that remain** (by design, documented in `docs/KNOWN_LIMITATIONS.md`):
- Ordinary USB sticks are copyable storage, not hardware security keys.
- Same-user malware defeats any password manager while it is in use.
- Rollback detection needs a witness (a USB key or backup) and cannot work after a recovery-code-only unlock.
- Backup version numbers are unauthenticated until unlock, so a false alarm is possible.

**Release-readiness recommendation: not yet production-ready** (see §6). The core is in good shape. The remaining blockers are:
- an independent audit;
- physical-hardware and clean-machine testing;
- code signing and a signed update channel;
- coverage-guided fuzzing.

---

## 2. Architecture map (verified against source)

```
React UI (WebView2, CSP script-src 'self', no plugins but dialog:allow-open)
   │  46 Tauri commands (apps/desktop/src-tauri/src/commands.rs)
Desktop shell: state.rs (Mutex<Inner>{session, settings, breaches}), system.rs (auto-lock),
   backup_sync.rs, breach.rs (HIBP k-anonymity), p2p.rs (bundled Syncthing via REST on 127.0.0.1)
   │
duoverrou-core: crypto.rs (wrappers only), format.rs (header, KDF params, AAD/info labels),
   vault.rs (LockedVault → Session; single write path `commit`), keyfile.rs (128-byte USB file),
   recovery.rs (DVR1 code), usb.rs (drive scan + removal watcher), entry.rs, generator.rs
   │
vault.dvdb (SQLite: meta.header JSON + records(id, nonce, ct)); <id>.dvkey on USB; *.dvbackup copies
```

**Where plaintext secrets exist:**
- **Passphrase:** IPC JSON → `Zeroizing<String>` → Argon2.
- **K_pw, VEK, K_rec, K_mac:** `Zeroizing`, held only in `Session.keys`.
- **USB private key:** read from the key file into `Zeroizing`.
- **Recovery code:** `Zeroizing` during parse and display.
- **Entries:** `Entry`/`EntryInput` are `ZeroizeOnDrop`. Decrypted in `get_record` and returned to the UI only by `reveal_secret`, behind the re-auth window.
- **Header MAC check value:** `kpw_check` lives in the system record (zeroized on drop).
- **Nothing in plaintext is written to disk:** verified by the existing `no_plaintext_on_disk` test.

**Key lifecycle verified:**

| Step | Behaviour |
|---|---|
| create | VEK random; master slot sealed with HPKE PSK; recovery slot sealed with HPKE Base. Written to a temp file, then renamed. |
| unlock | Key file checks, then KDF ceiling, then HPKE open, then the header MAC is checked *before* trust. The on-disk header must equal the authenticated one; then the integrity checks run. |
| enrol | Requires the passphrase. Key file written first (an orphan is harmless), then one transaction. |
| revoke / passphrase change / recovery rotation | New VEK; every record re-encrypted, all slots re-sealed, in **one SQLite transaction** (journal DELETE, synchronous FULL). A crash leaves the old or the new state, never a mix. |
| lock | The session is dropped and keys are zeroized. The UI unmounts all secret state. |
| restore | Header format checked, copied to a temp file, fsynced, renamed. Must then be unlocked normally. |

---

## 3. Tauri command authorization table

| Command | Sensitive operation | Authentication enforced in Rust | Risk / notes |
|---|---|---|---|
| app_status, list_drives, syncthing_installed, suggest_cloud_folders | Public info | none | Low |
| generate_password, password_strength | Local computation | none | Low |
| create_vault | Creates vault + key | none; refused if a vault exists | Low |
| unlock_usb / unlock_recovery | Opens vault | key file + passphrase / recovery code | Argon2 cost per attempt |
| lock, touch | Lock / activity | none | — |
| vault_info, devices, list_entries, email_overview, security_report | Metadata | session | Titles/usernames/emails shown without re-auth (by design) |
| entry_detail | Metadata + **notes** | session | Notes are returned without re-auth (recommendation R2) |
| reveal_secret | Password, codes, TOTP info, history | session + re-auth within window | History is returned as a whole (R3) |
| add/update/delete_entry | Modify vault | session | — |
| enroll_usb, revoke_device, rotate_recovery_code, keep_this_vault | Key management | session + passphrase | — |
| change_passphrase | Key management | session + current passphrase (not in a recovery-code session, by design) | Documented recovery flow |
| write_backup, backup_status, sync_backups_now | Backups | session | — |
| restore_backup, restore_from_folder | Install a vault | none; refused if a vault exists | New-PC flow |
| get_settings | Read settings | none | Low |
| **set_settings, add/remove_backup_folder** | Lock timings, backup destinations | **session (DV-06 fix)**; p2p flag only via sync_enable | Was unauthenticated |
| breach_status, check_breaches, check_password_breach | Network leak check | session + opt-in | — |
| sync_status | Device ID, pairing state | none | Needed for the new-PC restore |
| sync_enable, sync_add/remove_device, sync_dismiss_pending | Who receives backups | session once a vault exists | — |
| list_backup_copies | Public headers | none | — |
| **use_backup_copy** | Replace vault file | none (locked flow); **copy must be ≥ live version and plausible (DV-07 fix)** | Original kept aside |
| load_sample_entries | Fake data | refused in release builds | — |

---

## 4. Findings

### DV-01 — Vault becomes permanently unopenable after repeated rotations (P1, confirmed, fixed)
- **Files:** `crates/duoverrou-core/src/format.rs:232` (`check_format`); `vault.rs` (`rotate_recovery_code`, `enroll_usb`, `rotate`).
- **Root cause:**
  - Revocation clears a slot's key material but keeps the slot in the header.
  - Each recovery-code replacement and each USB enrolment adds a slot, while `check_format` refused any header with more than 16 slots.
  - Writing never enforced the limit; only reading did.
- **Preconditions:** none beyond normal use, e.g. 15 recovery-code replacements, or about 14 enrol/revoke cycles.
- **Impact:** the vault and every backup written after the threshold fail to open with `UnsupportedFormat`. Total loss of access without a patched build.
- **Validation:** `repeated_rotations_never_make_the_vault_unopenable` failed before the fix ("the vault must still open: UnsupportedFormat").
- **Correction:**
  - prune the oldest revoked slots on every write (`vault.rs` `prune_revoked_slots`);
  - accept up to 256 slots (≤ 16 active) when reading, to rescue affected vaults;
  - list pruned revoked devices from the encrypted system record so history stays visible.
- **Test:** `audit_tests::repeated_rotations_never_make_the_vault_unopenable`.

### DV-02 — Generation overflow from forged version numbers (P2, confirmed, fixed)
- **Files:** `vault.rs:197` (`finalize_header`), `vault.rs:614` (`adopt_as_latest`), `backup_sync.rs`, `commands.rs` (`keep_this_vault`, copies).
- **Root cause:** generations read from backup headers and USB key pins are not authenticated before unlock. `adopt_as_latest` copied them into the vault, and `finalize_header` did an unchecked `+1`.
- **Preconditions:**
  - write access to any backup folder, a paired Syncthing device, or the USB key;
  - then the user clicks "Keep this PC's version" or accepts the integrity warning.
- **Impact:**
  - debug builds panic;
  - release builds wrap the generation to 0, giving a permanent false rollback alarm. Pins can never be lowered, so rollback detection is effectively disabled.
- **Validation:** `absurd_generation_from_a_forged_backup_or_pin_is_refused` panicked ("attempt to add with overflow") before the fix.
- **Correction:**
  - `checked_add`;
  - `plausible_generation` (≤ live + 2³²), applied to adopt, alarm, classification and the list of copies;
  - implausible backups are treated as corrupt: replaced, with the old file kept aside.
- **Test:** `audit_tests::absurd_generation_from_a_forged_backup_or_pin_is_refused`.

### DV-03 — KDF parameter ceiling allowed memory/time DoS (P3, confirmed, fixed)
- **File:** `format.rs:107`.
- **Root cause:** the unlock ceiling (4 GiB, t = 64) was 8× above anything DuoVerrou creates. Parameters are checked by the MAC only *after* the KDF runs.
- **Preconditions:** the user unlocks a crafted header, e.g. a poisoned backup restored on a new PC.
- **Impact:** out-of-memory crash or a multi-minute hang. No confidentiality impact.
- **Correction:** ceiling lowered to 1 GiB / t ≤ 32, compatible with every vault DuoVerrou can create (≤ 512 MiB, t ≤ 32).
- **Downgrade analysis:** lowering parameters is not an attack. They are bound into the USB slot AAD and the MAC, so changed values make unlock fail.
- **Test:** `audit_tests::unlock_refuses_kdf_parameters_beyond_what_duoverrou_ever_creates`.

### DV-04 — Bundled Syncthing controllable by any local process (P2, confirmed, fixed)
- **File:** `apps/desktop/src-tauri/src/p2p.rs` (`configure`).
- **Root cause:** the private instance had an API key but no web-interface user or password. With no GUI auth, Syncthing hands out a CSRF token to anyone who loads `http://127.0.0.1:<port>/`, and that token authorises the REST API.
- **Preconditions:** device sync turned on. The attacker is another local process, another Windows user on the same PC, or a browser page if it can reach loopback with the right host header.
- **Impact:**
  - add a device and share "DuoVerrou Backups" with it, exfiltrating the **encrypted** backups;
  - delete or replace backups.
  - Decryption still needs a key file + passphrase, or the recovery code. Offline guessing is possible only for someone who also holds a key file.
- **Validation (live):**
  - anonymous REST call with the GUI's CSRF token: **HTTP 200** before the fix, **HTTP 403** after;
  - asserted in `p2p::tests::two_instances_pair_and_sync_a_backup` (ignored network test, run and passing).
- **Correction:** a random 192-bit GUI password is set on every start if missing; DuoVerrou keeps using the API key.
- **Note for this PC:** the copy of DuoVerrou currently installed here runs device sync **without** this fix. Installing the fixed build applies it automatically on the next start.

### DV-05 — Sign-in start bypassed the Syncthing hash check (P3, confirmed, fixed)
- **File:** `p2p.rs:227` (`set_autostart`), `main.rs:17`.
- **Root cause:** the Run key launched `syncthing.exe` directly. Only in-app starts verified its SHA-256.
- **Preconditions:** write access to the install folder. Per-machine installs need admin; older per-user installs did not.
- **Correction:** the Run key now runs `duoverrou-desktop.exe --start-sync "<data dir>"`, which verifies the hash, starts Syncthing and exits without a window.
- **Tests:**
  - `p2p::tests::autostart_entry_round_trip` asserts the entry no longer contains `syncthing.exe`;
  - manually verified: a binary with one byte appended is refused and nothing is started.

### DV-06 — Security settings changeable while locked (P2, confirmed, fixed)
- **File:** `commands.rs:627-660` (`require_unlocked`, `set_settings`), `add_backup_folder`, `remove_backup_folder`.
- **Root cause:** these commands did not check for a session. `set_settings` also accepted a `p2p_sync` value directly, bypassing `sync_enable`.
- **Impact:** someone at a locked DuoVerrou could:
  - turn off inactivity and Windows-lock locking for the next session;
  - point backups at a folder they control;
  - flag device sync on.
- **Correction:** these commands require an unlocked session, and `p2p_sync` can only change through `sync_enable`. No UI flow used them while locked (checked).

### DV-07 — "Use this copy" could roll the vault back (P3, confirmed, fixed)
- **File:** `commands.rs:1083`.
- **Root cause:** any discovered copy was accepted, including older ones, and while locked.
- **Impact:** the UI itself could replace the vault with an older backup. The original was kept aside, and USB pins would raise the alarm.
- **Correction:** only copies at least as new as the live vault, and plausible (DV-02), are accepted.

### DV-08 — Backup replaced before validation and flush (P3, hardening; not reproduced)
- **Files:** `vault.rs` (`write_backup_file`, `restore_backup`, `sync_file`).
- **Root cause:** `VACUUM INTO` → rename without fsync; validation happened after the rename.
- **Impact:** a power cut during a backup could replace a good backup with a truncated one.
- **Correction:** validate the new file, `sync_all`, then rename.
- **Related test:** `truncated_backups_never_yield_wrong_data` shows truncated files never open with different contents.

### DV-09 — Syncthing process hygiene (P3, hardening, fixed)
- The child process inherited DuoVerrou's stdio handles. This was found when a failing test hung on its output pipe; it now gets null stdio.
- UPnP/NAT-PMP is disabled, so DuoVerrou no longer asks the home router to open ports.

### DV-10 — Vulnerable dependency (P2, confirmed, fixed)
- `curve25519-dalek` 5.0.0, the X25519 implementation used by HPKE: RUSTSEC-2026-0620 (scalar-multiplication bug in the AVX-512 backend). Exploitability for DuoVerrou was not assessed.
- Fix: lockfile-only update to 5.1.0. `cargo audit` now reports 0 vulnerabilities.
- 3 remaining *warnings* (glib, chrono, proc-macro-error) are Linux-only Tauri dependencies, not compiled on Windows.

### Reviewed, no defect found
- **Nonces:** XChaCha 192-bit random nonce per write (no realistic collision risk).
- **AAD binding:**
  - `vault_id || record_id` (new tests: cross-vault and in-vault substitution rejected);
  - HPKE `info`/`aad` bind vault, slot, role, pk and KDF params;
  - PSK id constant with domain-separated labels.
- **Header and MAC:** HMAC verified with `verify_slice` (constant time); the header on disk must equal the authenticated one (TOCTOU closed).
- **Rollback:**
  - record-set commitment detects deletion, addition and replay of individual records;
  - the system record carries its generation, so replaying it is detected.
- **Transactions:** rotation, enrolment, deletion and entry writes go through one transaction with full sync. A crash leaves either the old or the new state.
- **Key file:** fixed length, magic, version, checksum, reserved bytes zero, role check. Fuzzed by the existing proptest.
- **Recovery code:** 256-bit key with a 16-bit checksum; parse fuzzed.
- **Frontend:**
  - no `localStorage`/`sessionStorage`, no `console` logging, no `dangerouslySetInnerHTML`;
  - revealed values hide on timer, blur and visibility change;
  - the whole tree unmounts on lock;
  - clipboard is used only for the non-secret Syncthing device ID;
  - CSP strict; capabilities minimal (no fs/shell/http plugins).
- **Error paths:** error strings contain no secret values. Secret types (`KeyFile`, `RecoveryCode`, `Keys`) do not implement `Debug`.

---

## 5. Remediation summary

**Files changed**
- Core:
  - `crates/duoverrou-core/src/format.rs`;
  - `crates/duoverrou-core/src/vault.rs`;
  - `crates/duoverrou-core/src/tests/mod.rs`;
  - new `crates/duoverrou-core/src/tests/audit_tests.rs`.
- Desktop: `apps/desktop/src-tauri/src/{commands.rs, backup_sync.rs, p2p.rs, main.rs}`.
- New CI: `.github/workflows/ci.yml` (tests, clippy, cargo audit, npm build, npm audit).
- Docs:
  - `CRYPTOGRAPHIC_SPECIFICATION.md`, `SECURITY_DECISION_LOG.md` (D-024 to D-026), `KNOWN_LIMITATIONS.md` (17 to 20);
  - `DEPENDENCY_INVENTORY.md`, `DECENTRALIZED_SYNC.md`, `TESTING_STRATEGY.md`, `README.md`;
  - this report.

**Dependencies modified:** `curve25519-dalek` 5.0.0 → 5.1.0 (`Cargo.lock` only).

**Tests added (core):**
- 8 tests in `audit_tests.rs`, 3 of them property-based (48 cases each).
- 3 of the 8 reproduced defects and failed before the fixes: DV-01, DV-02, DV-03.

**Tests extended (desktop, network, ignored by default):**
- `two_instances_pair_and_sync_a_backup` (+ the DV-04 assertion);
- `autostart_entry_round_trip` (DV-05 assertion).

**Tests executed on 2026-12-01:**

| Suite | Result |
|---|---|
| `cargo test --workspace` | **63 passed, 0 failed** (54 core + 9 desktop; 3 network tests ignored) |
| `cargo test -- --ignored two_instances` | passed (20 s) |
| `cargo test -- --ignored autostart` | passed |
| `cargo audit` | 0 vulnerabilities, 3 allowed warnings (Linux-only) |
| `npm audit` | 0 vulnerabilities |
| `npm run build` | passed (type check + production build) |
| `cargo clippy` | 6 style warnings, none security-relevant (one "identical blocks" checked: intentional) |
| Manual | tampered syncthing.exe refused by `--start-sync`; headless start works |

**Not tested (unverified):**
- physical USB sticks (removal during operations, sleep/resume on real hardware);
- a clean-machine install of the new build;
- the multi-user Windows scenario for DV-04, verified on one account via loopback;
- disk-full conditions;
- coverage-guided fuzzing (`cargo fuzz` needs a nightly toolchain with sanitizers);
- the GUI screens after these changes.

**Remaining risks:** see `docs/KNOWN_LIMITATIONS.md` items 1–20. The most important:
- copyable USB keys (1);
- offline guessing with a stolen key file plus a backup (2);
- the recovery code as a single factor (3);
- rollback needs a witness (5);
- endpoint malware (6);
- forged "newer" backups can raise a false alarm (18);
- IPC buffers not zeroized (20).

**Recommendations not implemented:**
- **R1:** add HPKE RFC 9180 Appendix A known-answer vectors to our own suite. Today we rely on the `hpke` crate's KATs.
- **R2:** consider treating `notes` as secret (re-auth to show).
- **R3:** reveal password history one item at a time.
- **R4:** authenticate backup generations when possible: verify the backup's header MAC with the live `K_mac` when the VEK has not rotated, and label unverified alarms.
- **R5:** pin GitHub Actions to commit SHAs.
- **R6:** add `cargo deny` (licences and sources) and a CycloneDX SBOM step to CI.
- **R7:** remove the Run key on uninstall (NSIS hook). *Done after the audit (D-028).*
- **R8:** release the session mutex during Argon2 in `reveal_secret`, so a lock request is never delayed (limitation 19).

---

## 6. Release-readiness checklist

- [x] Confirmed P1/P2 defects from this audit fixed with regression tests
- [x] `cargo audit` / `npm audit` clean (vulnerabilities)
- [x] CI workflow running tests and audits
- [ ] Independent third-party security audit (crypto core, key management, Syncthing integration)
- [ ] Manual test plan on **physical** USB sticks, sleep/resume, removal during operations (`TESTING_STRATEGY.md` §3)
- [ ] Clean-machine install/upgrade/uninstall test of the per-machine installer, including the sign-in entry
- [ ] Multi-user Windows test of the Syncthing GUI password (DV-04)
- [ ] Authenticode code signing of the installer and binaries; signed update channel
- [ ] Coverage-guided fuzzing of header, key file, backup and recovery parsers (nightly + `cargo fuzz`)
- [ ] HPKE RFC 9180 KATs in the local suite (R1)
- [ ] SBOM generated and published per release; `cargo deny` in CI
- [ ] GitHub Actions pinned by SHA
- [ ] Process for shipping Syncthing security updates (release checklist step 4)
- [ ] Decide on R2–R4 and R8
- [ ] Legal/regulatory: ANSSI cryptology declaration, CRA vulnerability-handling process, security contact (`SECURITY.md`)

---

# Part 2 — Second audit pass (2026-12-01, later the same day)

**Scope:**
- code added since Part 1: several vaults (`vaults.rs`, start screen), installer hooks (`windows/installer-hooks.nsh`), sign-in start;
- the attacker scenarios below.

Part 1 findings were re-checked against the current code and remain fixed. Every issue below was reproduced by a failing test before being fixed.

## New findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| DV-11 | **P1** | Two sessions on one vault (e.g. DuoVerrou started twice): a stale session's ordinary write after the other rotated the vault key made **existing entries undecryptable** | Fixed + test; app now single-instance |
| DV-12 | P2 | Vault/backup files containing SQL **triggers or views** were accepted; a poisoned backup, once restored, would run attacker SQL on every write | Fixed + test |
| DV-13 | P2 | Malicious USB layout: a `DUOVERROU` folder that is a **junction** redirected key files and backups elsewhere (confirmed); a planted **file link** at the temporary key name would be followed and overwrite a user file (unverified here: creating file links needs admin/Developer Mode) | Fixed + tests |
| DV-14 | P3 | Header loaded fully before validation (a huge header on a USB stick is re-read automatically while the drive list refreshes) | Fixed (1 MiB cap) + test |

### DV-11 — Lost update / undecryptable vault from a stale session (P1, confirmed, fixed)
- **Files:** `crates/duoverrou-core/src/vault.rs` (`Session::commit`), `apps/desktop/src-tauri/src/main.rs`.
- **Root cause:**
  - each session writes the header from its in-memory copy;
  - nothing checked that the on-disk header was still the one the session opened;
  - Tauri did not prevent a second instance.
- **Reproduction (before the fix):**
  1. session A rotates the vault key;
  2. stale session B adds an entry: `Ok(())`;
  3. reopening the vault: the first entry fails with "an encrypted record failed integrity verification". **Data loss.**
- **Correction:**
  - `commit` uses an `IMMEDIATE` transaction, re-reads the header and refuses with `ConcurrentModification` if its generation or MAC changed;
  - the app uses `tauri-plugin-single-instance` (a second launch focuses the existing window).
- **Tests:**
  - `audit2_tests::stale_session_cannot_overwrite_a_newer_vault`;
  - `stale_session_ordinary_write_is_refused_and_can_retry_after_reopen`;
  - manual: second launch of the app exits by itself, the first keeps running.

### DV-12 — Booby-trapped SQLite schema (P2, confirmed, fixed)
- **Root cause:** `LockedVault::open` only parsed the `meta.header` row. A file with an extra `TRIGGER` (or `records` replaced by a `VIEW`) opened normally.
- **Preconditions:** the user restores or switches to a backup an attacker placed in a backup folder, on a paired device or on a USB stick.
- **Impact:** attacker-chosen SQL runs inside the user's vault on every write. It can delete or duplicate ciphertext (availability, defeating secure deletion). It cannot decrypt.
- **Correction:**
  - the schema must be exactly the 2 tables + 2 automatic indexes;
  - `PRAGMA trusted_schema = OFF` on every connection.
- **Compatibility:** checked read-only against the real vault on this PC (exactly 2 tables + 2 automatic indexes; header 954 bytes), so it opens as before.
- **Test:** `vault_files_with_triggers_or_views_are_refused`.

### DV-13 — Links on a malicious USB stick (P2, partly confirmed, fixed)
- **Root cause:** key files were created with `File::create` (follows links) at `<id>.dvkey.tmp`. Neither the `DUOVERROU` folder nor the files were checked for links/junctions.
- **Confirmed:** a junction `DUOVERROU → elsewhere` made enrolment and backups write into `elsewhere`.
- **Not reproduced on this PC:** the file-symlink case. The test skips itself when links can't be created, and the fix is in place regardless.
- **Correction:**
  - `keyfile::refuse_link` rejects symbolic links and any reparse point (junction) for the folder, the key file and the USB backup;
  - the temporary file is deleted first (deleting a link removes the link itself) and created with `create_new`.
  - User-chosen cloud folders are *not* restricted, because OneDrive folders can legitimately be redirected.
- **Tests:** `key_directory_that_is_a_link_is_refused`, `key_write_never_follows_a_planted_link`.

### DV-14 — Header size cap (P3, hardening)
- The header length is checked (≤ 1 MiB) before it is read.
- **Test:** `oversized_header_is_refused`.

### Verified, no defect
- **RFC 9180 known-answer tests now in our own suite:**
  - A.2.1 (Base mode) through DuoVerrou's own `x25519_public` and `hpke_open` wrappers;
  - A.2.2 (PSK mode) for the same suite at library level, plus a wrong-PSK rejection.
  - Both pass. Closes Part 1 recommendation R1.
- **Interrupted rotation:** a revocation that fails half-way (a damaged record) leaves generation, slots and all other entries exactly as before, and the "revoked" key still works. Test: `failed_rotation_leaves_the_vault_untouched`.
- **Several-vaults code:**
  - the UI can only select vault files DuoVerrou lists (path traversal and kept-aside copies rejected; unit test);
  - creating or restoring never overwrites;
  - a duplicate vault id is refused;
  - selecting, creating and restoring are refused while a vault is unlocked.
- **Installer hooks:**
  - stop only `$INSTDIR\syncthing.exe` (full-path match);
  - restart sync with `RunAsUser` (not elevated);
  - a real uninstall removes the sign-in entry.

## Attacker scenarios (requested list)

| # | Attacker can… | Result | What is exposed / mitigation |
|---|---|---|---|
| 1 | Steal an enrolled USB key | **Fails** without the passphrase | Key file alone opens nothing; revoke it (vault key rotates) |
| 2 | Copy the USB key | **Fails** without the passphrase; clone is undetectable | Copyable by design (limitation 1); revocation |
| 3 | Get the encrypted vault | **Fails** | Ciphertext + public header (vault id, slot public keys, KDF params, generation) |
| 4 | Modify headers before opening | **Detected** (MAC after KDF); KDF ceiling caps DoS; schema check (DV-12) | Unlock refuses |
| 5 | Replace backup files | Cannot be opened if forged; absurd versions ignored (DV-02); triggers refused (DV-12) | A plausible forged version number can raise a false alarm (limitation 18) |
| 6 | Supply a malicious USB stick | Links refused (DV-13); key file strictly parsed; header size capped (DV-14) | Simulated only; real-device test pending |
| 7 | Old vault + old USB key | **Detected** if any current key/backup is present (pins); a revoked key can't unlock new data | Without any witness, rollback is undetected (limitation 5) |
| 8 | Access the Windows account (malware) | **Succeeds** while the vault is in use | Out of scope for any password manager (limitation 6) |
| 9 | Modify app-directory files | Program Files needs admin; Syncthing hash checked on every start (DV-05); settings.json is user-writable (limitation 10) | — |
| 10 | Offline passphrase guessing | Possible only with key file **and** vault copy; Argon2id 512 MiB, ≥ 1 s per guess | Limitation 2; passphrase strength matters |
| 11 | Manipulate sync files | As 5; GUI password and loopback-only API (DV-04); versioning keeps 10 copies | Deletions propagate (recoverable from versions) |
| 12 | Interrupt key rotation | **Safe**: single transaction (tested) | — |
| 13 | Concurrent vault operations | **Was data loss (DV-11)**, now refused + single instance | — |
| 14 | Exploit the frontend/backend boundary | Authorization enforced in Rust (Part 1 table + DV-06); CSP strict; no fs/shell/http plugins | IPC buffers not zeroized (limitation 20) |

## Windows exposure (reviewed)

**Already in place:**
- **Process privileges:** the app runs as the user. The installer is elevated but restarts sync via `RunAsUser`.
- **Data folder:** `%APPDATA%` (user-only ACL by default).
- **Program folder:** Program Files (admin to modify).
- **WebView:** strict CSP, prototype freezing, no plugins beyond the folder picker, devtools absent in release.
- **Clipboard:** used only for the non-secret Syncthing device ID.

**Not implemented (documented, not claimed):**
- `VirtualLock` on key pages;
- excluding the process from Windows Error Reporting crash dumps;
- DPAPI protection of `settings.json`.
- Keys can reach the pagefile, the hibernation file or a crash dump (limitation 7).

## Part 2 remediation summary

**Files changed:**
- `crates/duoverrou-core/src/{vault.rs, keyfile.rs, error.rs, tests/mod.rs}`;
- new `tests/audit2_tests.rs`;
- `apps/desktop/src-tauri/{Cargo.toml, src/main.rs}`;
- docs.

**Dependency added:** `tauri-plugin-single-instance` 2.5.5 (official Tauri plugin). It brings Linux-only D-Bus crates (`zbus*`, `zvariant*`) that `cargo audit` flags as *unmaintained*. They are not compiled on Windows.

**Tests added:** 11 in `audit2_tests.rs`:
- 2 concurrency, 1 interrupted rotation, 2 USB-link, 2 booby-trapped-file;
- 2 RFC 9180 vectors;
- the Part 1 regression tests continue to pass.

**Tests executed:**

| Suite | Result |
|---|---|
| `cargo test --workspace` | **73 passed, 0 failed** (63 core + 10 desktop; 3 network tests ignored) |
| `cargo audit` | 0 vulnerabilities, 6 allowed warnings (all Linux-only) |
| `npm audit --omit=dev` | 0 vulnerabilities |
| `npm run build` | passes |
| GitHub CI on the Part 1 push | success |
| Single-instance, live | second launch exits, first keeps running |
| `key_write_never_follows_a_planted_link` | ran but **skipped its check** (no link privilege on this account) |

## Status by category

| Category | Items |
|---|---|
| **Verified (tests or live check)** | Crypto suite vs RFC 9180 vectors; AEAD binding (cross-vault, swap, truncation); header/MAC tampering; KDF ceiling; slot pruning (DV-01); generation cap (DV-02); concurrency refusal (DV-11); atomic rotation; schema check (DV-12); junction refusal (DV-13); Syncthing GUI password, hash check, sign-in path (DV-04/05); single instance |
| **Improved, not fully verified** | File-symlink trap (DV-13, could not create links here); installer stop/restart of Syncthing (built, not yet run on an upgrade); start screen with several vaults (not yet seen in the GUI); disk-full and power-loss behaviour (DV-08) |
| **Not yet implemented** | FIDO2 hardware keys; 2-of-3 recovery shares; browser extension and autofill; passkeys; import; signed updates; code signing; memory locking; crash-dump exclusion |
| **Requires external security review** | Whole crypto core and key management; Syncthing integration; installer |
| **Requires real hardware testing** | USB removal during operations; sleep/resume; real removable drives (FAT32/exFAT/NTFS); malicious-stick behaviour on real media; multi-user Windows (DV-04) |

**Production readiness: still not ready**, for the same blockers as Part 1 §6, minus R1 (now done) and R7 (done).
