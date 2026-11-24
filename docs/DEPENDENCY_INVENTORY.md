# DuoVerrou — Dependency Inventory

Exact transitive versions are pinned by `Cargo.lock` and `apps/desktop/package-lock.json` (both committed). A machine-readable SBOM (CycloneDX) is generated at release time (`RELEASE_CHECKLIST.md` step 9).

## Security-critical Rust crates (`duoverrou-core`)

| Crate | Version | Purpose | Notes |
|---|---|---|---|
| argon2 | 0.6.0 | Argon2id passphrase KDF | RustCrypto; `zeroize`, `parallel` features |
| hpke | 0.15.1 | RFC 9180 slot wrapping | rozbb/rust-hpke; ships RFC KAT suite; features limited to x25519, chacha, hkdfsha2 |
| curve25519-dalek | 5.x (via hpke) | X25519 | dalek-cryptography, audited lineage |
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
| @tauri-apps/api / @tauri-apps/cli | 2.12.5 / 2.12.6 | IPC / tooling |
| react / react-dom | 19.3.1 | UI |
| vite / @vitejs/plugin-react | 8.3.8 / 6.3.0 | Build (dev only) |
| typescript | 7.0.2 | Type checking (dev only) |

No UI component library, icon font or web font is loaded; all icons are inline SVG. No analytics or telemetry dependencies exist.

## Policy
- New crypto-path dependencies require a decision-log entry.
- Prefer RustCrypto / dalek / rustls ecosystem; reject unmaintained crates (no release > 18 months, open RUSTSEC advisory).
- `npm install --save-exact` only.
