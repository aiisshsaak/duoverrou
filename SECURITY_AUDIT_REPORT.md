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
- **R7:** remove the Run key on uninstall (NSIS hook).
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
