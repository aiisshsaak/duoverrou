# DuoVerrou — Development Roadmap

## Milestones

| # | Milestone | Content | Status |
|---|---|---|---|
| M1 | Security foundation | Threat model, crypto spec, key hierarchy, USB & recovery protocols; `duoverrou-core` with vault create/unlock, HPKE slots, record AEAD, enrol/revoke/rotate, recovery code, backups; 37 security tests | **Done** |
| M2 | Desktop GUI (Windows) | Tauri + React: onboarding, unlock, restore, dashboard, vault, USB devices, security center, backups, settings, prototype screens for email/passkeys; lock on USB removal / inactivity / OS lock / sleep / exit | **Done (dev build)**; real-hardware test pending |
| M3 | Hardening I | `WM_DEVICECHANGE` accelerator, `VirtualLock` for key pages, crash-dump suppression, cargo-fuzz targets, `cargo deny`/`audit` in CI, passphrase generator (EFF list), zxcvbn | Next |
| M4 | Vault features | Import (Bitwarden/KeePass/1Password/Chrome CSV), authenticated encrypted export, ~~rollback detection (generation pinned on USB)~~ done 2026-11-24, recovery drill | |
| M5 | Browser extension | Native host, pairing, MV3 extension, exact-domain autofill (see `BROWSER_EXTENSION_SECURITY.md`) | |
| M6 | Digital identity | OAuth inbox connections, alias providers, passkeys via WebAuthn | |
| M7 | Sync | Zero-knowledge sync server (Rust), device registry, conflict resolution | |
| M8 | Release | Independent crypto review, pentest, signed installer & updater, SBOM, reproducible builds | |

## Phase mapping
Phase 1 = M1 · Phase 2 = M2–M4 · Phase 3 = M5 · Phase 4 = M6 · Phase 5 = M7 · Phase 6 = M8.

## Development task list (next up)

- [ ] Test the release build with 3 physical USB sticks (FAT32 / exFAT / NTFS) — manual plan in `TESTING_STRATEGY.md` §3
- [ ] `WM_DEVICECHANGE` listener in Tauri for sub-100 ms removal lock
- [ ] `VirtualLock` / `SetProcessMitigationPolicy`; disable WER dumps for the process
- [ ] EFF large wordlist passphrase generator (bundled, checksum-verified)
- [ ] zxcvbn-rs strength estimation
- [ ] cargo-fuzz: `KeyFile::decode`, header JSON, `RecoveryCode::parse`
- [ ] CI: `cargo test`, `cargo clippy -D warnings`, `cargo deny`, `npm audit`, SBOM generation (CycloneDX)
- [ ] Import / export
- [ ] Generation pinning on USB key files (rollback detection)
- [ ] macOS / Linux removable-drive enumeration
