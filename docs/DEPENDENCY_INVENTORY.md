# DuoVerrou — Dependency Inventory

Exact transitive versions are pinned by `Cargo.lock` and `apps/desktop/package-lock.json` (both committed). A machine-readable SBOM (CycloneDX) is generated at release time (`RELEASE_CHECKLIST.md` step 9).

## Security-critical Rust crates (`duoverrou-core`)

| Crate | Version | Purpose | Notes |
|---|---|---|---|
| argon2 | 0.6.0 | Argon2id passphrase KDF | RustCrypto; `zeroize`, `parallel` features |
| hpke | 0.15.1 | RFC 9180 slot wrapping | rozbb/rust-hpke; ships RFC KAT suite; features limited to x25519, chacha, hkdfsha2 |
| curve25519-dalek | 5.1.0 (via hpke) | X25519 | dalek-cryptography, audited lineage. 5.0.0 → 5.1.0 for RUSTSEC-2026-0620 (2026-12 audit) |
| chacha20poly1305 | 0.11.0 | XChaCha20-Poly1305 records | RustCrypto AEAD (NCC-audited lineage) |
| hkdf / hmac / sha2 | 0.13.0 / 0.13.0 / 0.11.1 | HKDF, HMAC, SHA-256 | RustCrypto |
| getrandom | 0.4.3 | OS CSPRNG (`BCryptGenRandom`) | |
| subtle | 2.6.1 | Constant-time comparison | |
| zeroize | 1.9.2 | Wiping secrets on drop | |
| rusqlite | 0.43.0 (bundled SQLite via libsqlite3-sys 0.40.0) | Storage | bundled = no system SQLite dependency |
| serde / serde_json | 1.0.229 / 1.0.154 | Formats | |
| data-encoding / hex | 2.11.1 / 0.4.3 | Base32 recovery code, hex | |
| thiserror | 2.0.21 | Error types | |
| windows-sys | 0.61.2 | Drive enumeration, desktop-lock probe | Windows only |

Dev only: proptest 1.12.0, tempfile 3.27.0.

## Desktop

| Package | Version | Purpose |
|---|---|---|
| tauri / tauri-build | 2.12.7 / 2.7.6 | Desktop shell |
| tauri-plugin-single-instance | 2.5.5 | One DuoVerrou at a time (audit DV-11) |
| @tauri-apps/api / @tauri-apps/cli | 2.12.5 / 2.12.6 | IPC / tooling |
| react / react-dom | 19.3.1 | UI |
| vite / @vitejs/plugin-react | 8.3.8 / 6.3.0 | Build (dev only) |
| typescript | 7.0.2 | Type checking (dev only) |

| sha1 | 0.11.0 | SHA-1 for the opt-in leak check (Have I Been Pwned range API format only; never used for security) |
| ureq | 3.5.2 (rustls, ring, webpki-roots) | HTTPS to api.pwnedpasswords.com; plain HTTP to the bundled Syncthing on 127.0.0.1 |

### Bundled third-party binary

| Component | Version | Licence | Source & verification |
|---|---|---|---|
| Syncthing (`syncthing.exe`, windows-amd64) | v2.1.7 | MPL-2.0 (licence and authors shipped in `licenses/`) | Official GitHub release. `sha256sum.txt.asc` verified with the Syncthing release key (FBA2 E162 F2F4 4657 B38F 0309 E566 5F9B D597 0C47). Zip SHA-256 `3ce7da77…4172ecfe1`, exe SHA-256 `cd9aea20…6ca7891`, pinned in `scripts/fetch-syncthing.ps1` and re-checked by the app before every launch. Not committed to git. Source: https://github.com/syncthing/syncthing/tree/v2.1.7 |

No UI component library, icon font or web font is loaded; all icons are inline SVG. No analytics or telemetry dependencies exist. Syncthing usage reporting and crash reporting are switched off by DuoVerrou.

## Policy
- New crypto-path dependencies require a decision-log entry.
- Prefer RustCrypto / dalek / rustls ecosystem; reject unmaintained crates (no release > 18 months, open RUSTSEC advisory).
- `npm install --save-exact` only.

## Automated checks
`.github/workflows/ci.yml` runs on every push: `cargo test --workspace --locked`, `cargo clippy`, `cargo audit` (RustSec), `npm ci`, `npm run build` (type check + production build), `npm audit --omit=dev`.

Known accepted `cargo audit` warnings (not vulnerabilities, not compiled on Windows): `glib` 0.18.5 (RUSTSEC-2024-0429, unsound), `proc-macro-error` 1.0.4 and `chrono` 0.4.45 (unmaintained). All three come from Tauri's Linux GTK stack. `zbus_names`, `zvariant`, `zvariant_derive` (unmaintained) come from the single-instance plugin's Linux D-Bus backend; also not compiled on Windows.
