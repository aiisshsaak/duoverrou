# DuoVerrou

**One identity. One vault. Multiple physical USB keys. No password chaos.**

DuoVerrou is a zero-knowledge personal identity vault for Windows (macOS/Linux/mobile later). It is opened with your **master passphrase and any one of your enrolled ordinary USB sticks**. It includes:

- encrypted password storage
- automatic locking
- encrypted USB backups
- a paper recovery code
- a security center

Email identities and passkeys exist as clearly marked prototype screens.

> Ordinary USB drives are copyable storage, not secure hardware. DuoVerrou never claims otherwise: security comes from the *combination* of passphrase and USB key, and revoking a key re-encrypts the vault. See [Known limitations](docs/KNOWN_LIMITATIONS.md).

## Status

| Area | Status |
|---|---|
| Crypto core, USB keys, revocation, recovery, backups | ✅ Live — 73 automated tests (63 core security + 10 desktop), incl. anti-rollback and property tests, plus 3 network tests run on demand. Audited 2026-12-01: see [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) |
| Desktop GUI (Tauri + React): onboarding, unlock, dashboard, vault, USB devices, security center, backups, settings | ✅ Live (dev build; real-hardware test pending) |
| Auto-lock: USB removal, inactivity, Windows lock, sleep, exit, manual | ✅ Live |
| Email identities | 🟨 Partial (address overview live; OAuth/aliases prototype) |
| Leaked-password check (Have I Been Pwned, opt-in, k-anonymity) | ✅ Live |
| Device-to-device backup sync (bundled Syncthing, opt-in) | ✅ Live (tested between two instances on one PC) |
| Several vaults on one PC (e.g. Personal, Work), chosen at start | ✅ Live (not yet tried in the GUI) |
| Passkeys | 🟧 Coming soon |
| Browser extension, import/export, full vault sync | ⏳ Planned ([roadmap](docs/DEVELOPMENT_ROADMAP.md)) |

## Repository layout

```
crates/duoverrou-core     Rust: key hierarchy, vault format, USB keys, recovery, tests
crates/duoverrou-cli      Developer harness (Argon2 benchmark, drive listing)
apps/desktop             Tauri 2 + React 19 + TypeScript desktop app
  src-tauri/             Rust command layer (holds the unlocked session)
  src/                   UI (screens/, components/)
docs/                    Architecture, threat model, specifications, checklists
```

## Build & run (developers)

Prerequisites: Rust stable (MSVC), Node 20+, WebView2 (built into Windows 11).

```powershell
cargo test --workspace
```
Fetch the bundled Syncthing once (pinned version, hash-verified; not stored in git):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/fetch-syncthing.ps1
```
```powershell
cd apps/desktop; npm ci; npx tauri dev
```
```powershell
cd apps/desktop; npx tauri build
```

Testing the GUI without USB hardware (debug builds only, compiled out of release):

```powershell
$env:DUOVERROU_DEV_SIMULATED_USB="C:\temp\dv-usb"; $env:DUOVERROU_DEV_DATA_DIR="C:\temp\dv-data"; npx tauri dev
```
Each sub-folder of `C:\temp\dv-usb` appears as a "SIMULATED" removable drive; deleting its `DUOVERROU` folder simulates unplugging.

## Documentation

| Document | Content |
|---|---|
| [Product requirements](docs/PRODUCT_REQUIREMENTS.md) | Features, NFRs, status |
| [System architecture](docs/SYSTEM_ARCHITECTURE.md) | Initial assessment, components, trust boundaries |
| [Threat model](docs/THREAT_MODEL.md) | 21 scenarios, mitigated vs out of scope |
| [Cryptographic specification](docs/CRYPTOGRAPHIC_SPECIFICATION.md) | Key hierarchy, formats, procedures |
| [USB device specification](docs/USB_DEVICE_SPECIFICATION.md) | Key file, enrolment, revocation, removal lock |
| [Recovery design](docs/RECOVERY_DESIGN.md) | Recovery code, scenarios R1–R7 |
| [Browser extension security](docs/BROWSER_EXTENSION_SECURITY.md) | Phase 3 design |
| [Email integration](docs/EMAIL_INTEGRATION.md) | Phase 4 design |
| [Decentralized backup & sync](docs/DECENTRALIZED_SYNC.md) | Syncthing today, built-in P2P design |
| [Roadmap & task list](docs/DEVELOPMENT_ROADMAP.md) | Milestones M1–M8 |
| [Testing strategy & test plan](docs/TESTING_STRATEGY.md) | Automated coverage, manual hardware plan |
| [Security audit checklist](docs/SECURITY_AUDIT_CHECKLIST.md) | Pre-release audit items |
| [Known limitations](docs/KNOWN_LIMITATIONS.md) | What DuoVerrou does not protect |
| [Security decision log](docs/SECURITY_DECISION_LOG.md) | D-001 … D-018 incl. Argon2id benchmark |
| [Dependency inventory](docs/DEPENDENCY_INVENTORY.md) | Pinned crates/packages |
| [Release checklist](docs/RELEASE_CHECKLIST.md) | Release gate |
