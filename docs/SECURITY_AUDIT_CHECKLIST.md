# DuoVerrou — Security Audit Checklist

Mark each item with evidence (test name, commit, reviewer) before release.

## Cryptography
- [x] No custom primitives; only Argon2id, HPKE (RFC 9180), XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256 from maintained crates
- [x] All randomness from OS CSPRNG (`getrandom`)
- [x] Unique random nonces (192-bit) per record write; HPKE ephemeral per seal
- [x] Domain separation labels on every derivation, AAD and MAC (`DUOVERROU/v1/...`)
- [x] Header MAC verified before a session is created; constant-time compares
- [x] KDF parameter ceiling on unlock (DoS)
- [x] Versioned formats (`version` checked strictly)
- [x] KATs for SHA-256, HKDF, HMAC; regression vectors for subkeys
- [ ] Independent cryptographic review
- [ ] HPKE KAT run against RFC 9180 vectors in CI (crate has `kat` feature)

## Key management
- [x] VEK never written in clear; only HPKE-sealed
- [x] No key derived from drive serial / label / UUID
- [x] Revocation rotates VEK and re-encrypts atomically
- [x] Mistyped passphrase cannot corrupt slots (verifier check)
- [x] Cannot revoke last unlock path or current session's key
- [ ] Rollback detection

## Storage & memory
- [x] `secure_delete=ON`, `synchronous=FULL`
- [x] Test proves no plaintext in vault / backup files
- [x] Zeroize on key buffers and entry structs
- [ ] VirtualLock, crash-dump suppression

## Application
- [x] Strict CSP; no remote content; no FS/shell/clipboard plugins
- [x] Backend re-validates drive paths against discovered drives
- [x] Reveal: timed, focus-loss hide, re-auth window; no clipboard
- [x] Lock on USB removal, inactivity, OS lock, sleep, exit, manual
- [x] Dev-only hooks compiled out of release (`debug_assertions`)
- [ ] Release build reviewed for absence of `DUOVERROU_DEV_*` strings

## Supply chain & release
- [x] `Cargo.lock` and `package-lock.json` committed; exact npm pins
- [ ] `cargo audit`, `cargo deny`, `npm audit` clean in CI
- [ ] SBOM (CycloneDX) generated per release
- [ ] Authenticode-signed installer; Tauri updater signature
- [ ] Penetration test; fuzzing campaign ≥ 24 h per target
