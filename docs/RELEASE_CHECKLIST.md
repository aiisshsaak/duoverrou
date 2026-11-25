# DuoVerrou — Release Checklist

1. `cargo test --workspace` — all green, no ignored security tests.
2. `cargo clippy --workspace -- -D warnings`; `cargo fmt --check`.
3. `cargo audit` / `cargo deny check`; `npm audit --omit=dev` — no unresolved advisories.
4. Check for a newer Syncthing release (security fixes). If there is one, verify its signed checksums, update `scripts/fetch-syncthing.ps1`, `EXE_SHA256` in `p2p.rs` and `DEPENDENCY_INVENTORY.md`. Run `scripts/fetch-syncthing.ps1`, then `cargo test -- --ignored` in `apps/desktop/src-tauri` (leak-check and Syncthing network tests).
4b. `cd apps/desktop; npm run build` (typecheck) then `npx tauri build` (release, NSIS, per-machine, bundles Syncthing).
5. Confirm release binary contains no `DUOVERROU_DEV_` strings (dev hooks compiled out).
6. Execute manual test plan `TESTING_STRATEGY.md` §3 on real USB drives and a clean PC.
7. Re-run Argon2id benchmark on the minimum supported hardware; update D-004 if needed.
8. Update `THREAT_MODEL.md`, `KNOWN_LIMITATIONS.md`, `SECURITY_AUDIT_CHECKLIST.md`.
9. Generate SBOM (CycloneDX for Cargo and npm); attach to release.
10. Sign installer (Authenticode) and updater artifacts; publish checksums.
11. Tag release; changelog lists security-relevant changes explicitly.
