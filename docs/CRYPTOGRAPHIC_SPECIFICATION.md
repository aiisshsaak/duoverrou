# DuoVerrou — Cryptographic Specification (format v1)

No primitive in this document is custom. Everything is composed from reviewed standards via maintained RustCrypto / `hpke` crates (see `DEPENDENCY_INVENTORY.md`).

## 1. Primitives

| Purpose | Algorithm | Standard | Crate |
|---|---|---|---|
| Passphrase KDF | Argon2id v1.3 | RFC 9106 | `argon2` |
| Slot key wrapping | HPKE, suite `DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` / `ChaCha20-Poly1305`; PSK mode (USB slots), Base mode (recovery-code slot) | RFC 9180 | `hpke` |
| Record encryption | XChaCha20-Poly1305 (192-bit random nonces) | draft-irtf-cfrg-xchacha / RFC 8439 | `chacha20poly1305` |
| Subkey derivation | HKDF-SHA256 | RFC 5869 | `hkdf`, `sha2` |
| Header MAC | HMAC-SHA256 | RFC 2104 | `hmac` |
| Randomness | OS CSPRNG (`BCryptGenRandom` on Windows) | — | `getrandom` / `rand_core::OsRng` |
| Constant-time compare | — | — | `subtle` |
| Key-file checksum (corruption only, **not** security) | SHA-256 | FIPS 180-4 | `sha2` |

## 2. Key hierarchy

```
 Master passphrase (UTF-8, NFC-normalised*)          USB key file (random X25519 sk_usb)
            |                                                    |
   Argon2id(salt_vault, m, t, p) -> K_pw (32 B)                  |
            |                                                    |
            +------------- HPKE PSK mode -------------------------+
                           psk     = K_pw
                           psk_id  = "DUOVERROU/v1/passphrase"
                           sk_R    = sk_usb   (pk_usb stored in slot)
                           info    = "DUOVERROU/v1/slot" || vault_id || slot_id || role
                           aad     = canonical slot descriptor (§5.2)
                                     |
                     HPKE-sealed VEK (one envelope per slot)
                                     |
                         VEK  (32 random bytes, never stored in clear)
                                     |
            +------------------------+-------------------------+
     HKDF(VEK, "DUOVERROU/v1/record-key")        HKDF(VEK, "DUOVERROU/v1/header-mac")
            |                                                  |
     K_rec: XChaCha20-Poly1305 per record             K_mac: HMAC-SHA256 over header
```
\* NFC normalisation is applied by the UI layer before the passphrase reaches the core (Phase 2); the core treats the passphrase as bytes.

"Device authorization" in the product brief = the slot exists with status `active` inside the MAC-authenticated header. An OS-bound (DPAPI) factor is deliberately **not** in the v1 key path because it would make "restore on a clean computer with USB + passphrase" impossible; it is planned as an optional hardening for the local copy (see Decision D-007).

Recovery slot: HPKE **Base** mode to `pk_rec`, where `sk_rec` is the 32-byte recovery code printed on paper. No passphrase (its purpose is passphrase loss).

### Why HPKE instead of `KEK = HKDF(K_pw || usb_secret)`

With a symmetric USB secret, re-wrapping a *new* VEK (rotation on revocation) or re-wrapping under a *new* passphrase requires every USB secret to be present or escrowed. Escrowing them under the VEK would let a revoked party who once held the VEK learn the remaining USBs' secrets and defeat revocation. With HPKE the app only needs each slot's **public** key to re-wrap; private keys never leave their USB.

### Low-entropy PSK caveat (RFC 9180 §9.5)

HPKE PSK mode assumes a high-entropy PSK. Here `K_pw` derives from a human passphrase, so an attacker who holds `sk_usb` **and** the header can mount an offline dictionary attack on the passphrase. This is inherent to any 2-factor design where one factor is a copyable file; the cost per guess is set by Argon2id. This risk is listed in `KNOWN_LIMITATIONS.md`.

## 3. Argon2id parameters

- Parameters are stored in the header and bound into the header MAC.
- **Creation policy** (`KdfPolicy::production`): `p = 4`, `m = 512 MiB` (fallback 256 MiB on low-RAM machines, floor 64 MiB = RFC 9106 second recommended option), `t` calibrated at vault creation so that one derivation takes ≥ 1.0 s on the creating machine, `3 ≤ t ≤ 32`.
- **Unlock ceiling** (DoS guard against a malicious header): `m ≤ 4 GiB`, `t ≤ 64`, `p ≤ 16`.
- Salt: 16 random bytes per vault; regenerated on every passphrase change.
- Benchmark results for the reference machine are recorded in `docs/SECURITY_DECISION_LOG.md` (D-004) and reproducible with `duoverrou bench-kdf`.
- Tests use `KdfPolicy::insecure_for_tests()` (m = 64 KiB, t = 1). The production code path refuses to *create* a vault below the production floor.

## 4. Formats

### 4.1 Identifiers
`vault_id`, `slot_id`, `record_id`: 16 random bytes, hex-encoded in JSON.

### 4.2 Vault header (stored in SQLite `meta`, key `header`, JSON)

```json
{
  "format": "DUOVERROU-VAULT",
  "version": 1,
  "vault_id": "hex16",
  "generation": 7,
  "kdf": {"alg": "argon2id", "v": 19, "m_kib": 262144, "t": 3, "p": 4, "salt": "hex16"},
  "slots": [{
     "slot_id": "hex16", "role": "master|backup|recovery_usb|recovery_code",
     "status": "active|revoked",
     "pk": "hex32", "enc": "hex32", "ct": "hex48"
  }],
  "mac": "hex32"
}
```
Revoked slots keep `slot_id`, `role`, `status` only; `pk/enc/ct` are erased.

### 4.3 Canonical encodings
`len(x)` = big-endian u32 byte length. `||` = concatenation.

- **Slot descriptor (HPKE AAD)**: `"DUOVERROU/v1/slot-aad" || vault_id || slot_id || role_byte || pk || kdf_canon` (kdf_canon included only for passphrase slots).
- **kdf_canon**: `"argon2id" || u32(v) || u32(m_kib) || u32(t) || u32(p) || salt`.
- **Header MAC input**: `"DUOVERROU/v1/header" || u32(version) || vault_id || u64(generation) || kdf_canon || u32(n_slots) || for each slot: slot_id || role_byte || status_byte || len(pk)||pk || len(enc)||enc || len(ct)||ct`.

role bytes: master=1, backup=2, recovery_usb=3, recovery_code=4. status: active=1, revoked=2.

### 4.4 Records

`records(id BLOB PRIMARY KEY, nonce BLOB(24), ct BLOB)`.
`ct = XChaCha20-Poly1305(K_rec, nonce, plaintext, aad = "DUOVERROU/v1/record" || vault_id || record_id)`.
Plaintext = UTF-8 JSON of the entry. Record id `00…00` (16 zero bytes) is reserved for the **system record**: device registry (labels, enrolment/last-use/revocation dates), recovery-code creation date, and the passphrase check value `HKDF(K_pw, "DUOVERROU/v1/passphrase-check")` used to verify the passphrase before any re-sealing (decision D-009). Swapping ciphertexts between rows or between vaults fails authentication.

## 5. Procedures

### 5.1 Unlock (USB slot)
1. Parse key file (magic, version, checksum). Reject on any mismatch.
2. Load header; check `format`, `version == 1`, `vault_id` equals key-file vault id.
3. Find slot by `slot_id`; require `status == active`, role ∈ {master, backup, recovery_usb}; require `pk == X25519(sk_usb)` (constant-time).
4. Check KDF params within ceiling; `K_pw = Argon2id(...)`.
5. `VEK = HPKE.OpenPSK(...)`. Failure → generic `AuthenticationFailed` (no distinction between wrong passphrase and wrong file).
6. Derive `K_mac`, verify header MAC (constant-time). Failure → `HeaderTampered`; VEK zeroized.
7. Return session.

### 5.2 Enrol a slot (requires unlocked session + passphrase re-entry)
Generate `sk` (OsRng), write key file to USB atomically (temp + flush + rename), read back and verify, then within one SQLite transaction: append slot (HPKE-seal VEK), bump generation, recompute MAC, update encrypted device registry.

### 5.3 Revoke + rotate (default)
Requires passphrase re-entry (needed for `K_pw`). In one transaction: new VEK′; decrypt+re-encrypt every record under `K_rec′`; mark slot revoked and erase its envelope; re-seal VEK′ for every remaining active slot (USB slots: PSK mode with `K_pw` and stored `pk`; recovery-code slot: Base mode with stored `pk`); generation+1; new MAC.

### 5.4 Change passphrase
New salt, new `K_pw′`, re-seal VEK for every active USB slot using stored `pk`. Recovery slot unchanged. Optionally rotate VEK at the same time.

### 5.5 Recovery-code unlock
Decode Base32 code (with checksum) → `sk_rec` → HPKE Base open of the recovery slot → VEK → verify MAC. The UI then forces: set new passphrase (5.4), and recommends rotating the recovery code.

## 6. Randomness & nonces
All keys, salts, ids and nonces come from the OS CSPRNG. Record nonces are random 192-bit (collision probability negligible at any realistic record count). HPKE handles its own ephemeral keys.

## 7. Versioning & migration
`version` is checked strictly. A future v2 reader will migrate v1 vaults by unlocking with v1 rules and re-writing all envelopes and records in a single transaction, keeping a `.v1.bak` copy until the user confirms.

## 8. Memory handling
VEK, `K_pw`, `K_rec`, `K_mac`, key-file private keys and decrypted entries live in `zeroize::Zeroizing` containers and are wiped on drop. Rust may still make transient copies (moves, serde buffers, OS swap); see `KNOWN_LIMITATIONS.md`.
