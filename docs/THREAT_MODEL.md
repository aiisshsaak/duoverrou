# DuoVerrou — Threat Model

Method: asset-centric + STRIDE over the components in `SYSTEM_ARCHITECTURE.md`. Written **before** the encryption implementation and reviewed against it on 2026-11-24.

## 1. Assets

| ID | Asset | Sensitivity |
|---|---|---|
| A1 | Vault plaintext (credentials, notes, recovery codes, 2FA info) | Critical |
| A2 | VEK (vault encryption key) | Critical |
| A3 | Master passphrase | Critical |
| A4 | USB slot private keys (`.dvkey` files) | High (one factor of two) |
| A5 | Recovery code (paper) | Critical (single factor by design, offline) |
| A6 | OAuth tokens for email providers (Phase 4) | High |
| A7 | Metadata (number of records, device roles, timestamps) | Low–Medium |

## 2. Adversaries

| ID | Adversary | Capabilities |
|---|---|---|
| T-THIEF | Opportunistic thief | Physical possession of USB and/or laptop. |
| T-INSIDER | Person with brief physical access (family, colleague) | Can copy files from USB/PC, cannot run code persistently. |
| T-MAL | Same-user malware | Reads files, memory of user processes, keystrokes, screenshots. |
| T-ADMIN | Admin/kernel malware | Everything T-MAL can, plus kernel access. |
| T-NET | Network attacker | Observes/modifies traffic. |
| T-CLOUD | Compromised sync/hosting provider | Full access to server data and code. |
| T-SUPPLY | Supply-chain attacker | Malicious dependency or update. |
| T-REVOKED | Former holder of a now-revoked USB (+ possibly the passphrase) | Has an old copy of the vault and a key file. |

## 3. Scenarios

Legend: **M** = mitigated, **P** = partially mitigated, **O** = outside protection boundary (documented, not mitigated).

| # | Scenario | Result | How / why |
|---|---|---|---|
| 1 | **Stolen USB drive** (no passphrase, no vault file) | M | Key file contains only an X25519 private key. Without the vault header there is nothing to attack. |
| 1b | Stolen **backup/recovery USB carrying a `.dvbackup`** | P | Attacker holds key file + full encrypted vault → **offline passphrase guessing** limited only by Argon2id cost and passphrase strength. Mitigation: passphrase policy (min. length), Argon2id calibrated ≥ ~1 s / 256 MiB, user revokes the slot → VEK rotation makes the stolen backup's VEK useless for *future* data (old data in that backup stays exposed to a successful guesser). |
| 2 | **Cloned USB drive** | P | Key files are ordinary files; a clone works exactly like the original (tested: `cloned_key_file_unlocks_identically`). Clones **cannot be detected with certainty**. Mitigation: the passphrase is still required; slot revocation + VEK rotation disables all copies of a slot at once. |
| 3 | **Stolen computer** (powered off / locked app) | M | Vault file holds only ciphertext; no USB key material is stored on the PC (the app never caches key files). Requires USB + passphrase. |
| 3b | Stolen computer **while vault unlocked** | P | Removal of the USB locks; inactivity timeout locks; OS lock/sleep locks (Phase 2). A thief who keeps the USB inserted and the session active before timeout has access. |
| 4 | **Malware infection** (T-MAL) | O | Same-user malware can keylog the passphrase, copy the key file when the USB is inserted, and read process memory while unlocked. DuoVerrou cannot defend against a compromised endpoint. Reduced exposure: secrets only in memory while unlocked; no clipboard use; reveal disabled by default. |
| 5 | **Malicious browser extension** | P (Phase 3) | Desktop app verifies origin independently, exact eTLD+1/host match, user approval per fill, native-messaging allow-list by extension id. A malicious extension with page access can still read a filled password from the DOM: **O** for filled credentials. |
| 6 | **Keylogger** | O | Captures passphrase. The second factor (USB key file) still must be stolen; a keylogger *plus* file access (T-MAL) defeats both. |
| 7 | **Database theft** | M | Per-record XChaCha20-Poly1305; VEK only HPKE-wrapped. Attacker needs a key file *and* the passphrase. |
| 8 | **Cloud server compromise** | M (Phase 5) | Server only stores client-encrypted blobs. Remaining exposure: metadata listed in §5. Server can withhold/roll back data (availability, rollback) — detection via generation counters signed under VEK-derived MAC (P). |
| 9 | **Network interception** | M | No secrets ever leave the client unencrypted; TLS 1.3 for sync & OAuth on top. |
| 10 | **Brute force** | P | Online: UI backoff (cosmetic — attackers use offline attack). Offline requires key file + vault; Argon2id makes each guess expensive. Passphrase strength is the real control. 256-bit recovery code and USB keys are not brute-forceable. |
| 11 | **Lost master passphrase** | M | Recovery code (paper) unlocks without passphrase, then a new passphrase re-wraps all USB slots (possible without the USBs present thanks to HPKE). |
| 12 | **Lost USB devices** | M | Any other enrolled USB + passphrase, or recovery code. Lost device should be **revoked** (rotates VEK). |
| 13 | **Compromised backup** | P | Backups are fully encrypted; same as 1b. Old backups keep old VEKs — a revoked holder with an old backup can read data *as of that backup*. Documented. |
| 14 | **Malicious software update** | P (Phase 6) | Signed releases (Authenticode + Tauri updater Ed25519 signature), pinned dependencies, `cargo audit`/`cargo deny`, SBOM, reproducible builds as a goal. A compromised signing key is **O**. |
| 15 | **Header tampering / slot substitution** | M | Header MAC (HMAC-SHA256 under VEK-derived key) verified on every unlock; HPKE AAD binds slot fields; record AAD binds vault id + record id. Tested. |
| 16 | **Rollback of vault file** (restore old file containing a revoked slot) | M (conditional) | Every change bumps the MAC-authenticated generation; each USB key file pins the highest generation it has seen; unlocking an older file is refused until the user explicitly accepts, and newer copies are offered first (crypto spec §5.7). A record-set commitment in the encrypted system record catches single-record rollback/deletion/swap even without a key. Backups newer than the live vault are never overwritten and raise a visible alarm. **Residual (P):** undetected only if the attacker also rolls back every key and backup that saw the newer version, or the user accepts the warning. Tested: `integrity_tests.rs`. |
| 16b | **Destroy availability by poisoning backups** (forge or freeze backups so they stop updating) | M | Backups are compared by authenticated generation, not file time. A backup "ahead" of the vault is no longer a silent skip: it raises a critical alarm with explicit choices. A forged header fails `inspect_backup` and is simply replaced. |
| 17 | **T-REVOKED** with old vault copy + old key + passphrase | P | Revocation rotates the VEK, and no other slot's secret is ever escrowed, so the revoked party cannot derive the new VEK. They retain whatever data they could already decrypt. **User should also change the passphrase** if it might be known — the CLI warns. |
| 18 | Recovery code + recovery USB stolen together | O | Designed as full access. Documented: store separately. |
| 19 | Shoulder surfing / screen sharing on reveal | P | Reveal disabled by default, timed, focus-loss hide, screen-share warning (Phase 2). OS screenshots: **O**. |
| 20 | Cold-boot / swap / hibernation file contains key material | P | `zeroize` on drop; no guarantee against copies made by the OS (swap, hiberfil, crash dumps). Phase 2: `VirtualLock` for key pages, disable crash dumps for the process. |
| 21 | Supply chain (malicious crate) | P | Exact version pins + `Cargo.lock` committed, minimal dependency set (see `DEPENDENCY_INVENTORY.md`), `cargo audit`/`cargo vet` in CI (Phase 6). |

## 4. Explicit non-goals (outside the protection boundary)

- Protection while the OS user account or kernel is compromised.
- Detecting copies of USB key files.
- Recovering a vault when **every** valid USB slot + passphrase **and** the recovery code are lost. There is no backdoor; data is cryptographically unrecoverable.
- Protecting a password after it has been filled into a website.
- Physical tamper resistance of USB drives.

## 5. Metadata visible to a holder of the vault file (or sync server)

Vault id, format version, KDF parameters and salt, number of slots, each slot's role and status (active/revoked), slot public keys, header generation counter, number of records and each record's ciphertext size. **Not visible:** device labels, enrollment/last-use dates, any entry field (titles, domains, usernames all encrypted).

## 6. Review triggers

Re-run this threat model when: a new slot type is added, the file format version changes, sync ships, the browser extension IPC changes, or any dependency in the crypto path is replaced.
