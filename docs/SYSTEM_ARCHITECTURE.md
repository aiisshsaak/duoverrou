# DuoVerrou — System Architecture

Status: Phase 1 (security foundation). Owner: core team. Last reviewed: 2026-11-24.

## 1. Architectural assessment (initial state)

| Item | Finding |
|---|---|
| Repository | Empty at project start (no existing code to preserve). Not a git repository. |
| Host | Windows 11 Pro (x86_64), Visual Studio 2022 Community with MSVC C++ tools present. |
| Toolchain | Node 24 / npm 11 present. Rust was **absent**; installed via the official `Rustlang.Rustup` winget package (stable, `x86_64-pc-windows-msvc`). |
| Consequence | Greenfield. All architecture decisions are recorded in `docs/SECURITY_DECISION_LOG.md`. |

### Stack review (challenging the preferred stack)

| Layer | Proposed | Decision | Rationale |
|---|---|---|---|
| Core crypto & storage | Rust | **Keep** | Memory safety, mature RustCrypto ecosystem, `zeroize`. |
| Desktop shell | Tauri | **Keep, Phase 2** | Small attack surface vs. Electron; Rust backend holds all secrets, the WebView never receives the VEK. Tauri IPC commands must be allow-listed (capabilities). |
| UI | React + TS | **Keep, Phase 2** | UI only ever sees one decrypted entry at a time, on explicit request. |
| DB | SQLite | **Keep, with change** | Rather than SQLCipher, use plain SQLite with **per-record AEAD** plus the vault header stored *in the same file*. Rationale: header + records commit atomically (key rotation cannot leave the vault half-rotated), and per-record AEAD gives record-level integrity and binding (record id in AAD). |
| Slot wrapping | "KEK from passphrase + USB secret" | **Refined: HPKE (RFC 9180) PSK mode** | See `CRYPTOGRAPHIC_SPECIFICATION.md` §4. Allows VEK rotation and passphrase change without every USB present and without escrowing USB secrets. |
| Prototype UI | — | **CLI first** (`duoverrou`) | Phase 1 deliverable is verifiable from a terminal and by automated tests; the Tauri app consumes the same `duoverrou-core` crate. |

## 2. Component overview

```
                     +--------------------------------------------+
                     |              duoverrou-core (Rust)          |
 USB drive(s)        |  usb::KeyFile     crypto (Argon2id, HPKE,  |
 \DUOVERROU\*.dvkey --+->  watcher         XChaCha20-Poly1305,HKDF)|
                     |  vault::Vault  <-> store (SQLite, 1 file)   |
                     |  recovery, backup, generator               |
                     +------------^-------------------^-----------+
                                  |                   |
                       duoverrou-cli (Phase 1)   Tauri desktop (Phase 2)
                                                      ^
                                    native messaging  |  (Phase 3, origin-checked)
                                                      |
                                         Chromium MV3 extension
                                                      
                     Optional sync server (Phase 5): stores opaque
                     encrypted vault blobs only. Never sees keys.
```

### Crates / directories

| Path | Purpose | Phase |
|---|---|---|
| `crates/duoverrou-core` | All security-relevant logic: formats, key hierarchy, vault store, USB key files, removal watcher, recovery, backup, generator. No UI, no network. | 1 |
| `crates/duoverrou-cli` | `duoverrou` command-line prototype. | 1 |
| `apps/desktop` | Tauri + React desktop app. | 2 |
| `extension/chromium` | MV3 extension (TypeScript). | 3 |
| `server/sync` | Minimal Rust sync API storing ciphertext only. | 5 |
| `fuzz/` | cargo-fuzz targets for parsers. | 1–6 |

## 3. Data at rest

One vault = one SQLite file `vault.dvdb`:

| Table | Content | Plaintext? |
|---|---|---|
| `meta(key, value)` | `header` → JSON vault header (KDF params, slots with HPKE-wrapped VEK, header MAC) | Header is public by design; it contains no secrets. |
| `records(id, nonce, ciphertext)` | Entries and the encrypted device registry | Ciphertext only. Record id (random 128-bit), ciphertext length and row count are visible. |

USB drive: `X:\DUOVERROU\<vault-id-hex>.dvkey` — a 128-byte binary key file holding the slot's X25519 private key (see `USB_DEVICE_SPECIFICATION.md`). Recovery/backup USBs may also hold `X:\DUOVERROU\<vault-id-hex>.dvbackup` (a consistent SQLite copy of the vault — still fully encrypted).

## 4. Runtime model

1. **Locked** (default): process holds no VEK.
2. **Unlock**: read USB key file → Argon2id(passphrase) → HPKE-open slot → VEK → verify header MAC → **Unlocked session**.
3. **Unlocked session** holds the VEK and derived subkeys in `Zeroizing` buffers. A watcher polls the authorizing USB key file every 250 ms; if the file disappears or its content hash changes, the session locks (keys zeroized, handle dropped).
4. Additional lock triggers (inactivity, sleep, OS session lock, app exit, manual "emergency lock") feed the same `Session::lock()` path. CLI implements removal, inactivity, manual and exit; sleep / session-lock events (WM_POWERBROADCAST, WTS_SESSION_LOCK) are Phase 2 in the Tauri shell.

## 5. Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| Process memory of duoverrou-core while unlocked | trusted (but see Known Limitations: malware with same-user privileges defeats this) | — |
| Vault file on disk | — | Untrusted: integrity verified by header MAC and per-record AEAD. |
| USB drive content | — | Untrusted & copyable: parsed defensively; checksum is for corruption only. |
| Browser extension | — | Untrusted: desktop re-verifies origin & account association (Phase 3). |
| Sync server | — | Untrusted: sees ciphertext and minimal metadata only (Phase 5). |

## 6. Platform expansion

`duoverrou-core` has no Windows-specific code in its security path; drive enumeration is isolated in `usb::discover_key_files` (drive letters on Windows, mount points on macOS/Linux to be added). Android/iOS: USB OTG / Lightning-USB-C storage access differs per platform; mobile will likely use the OS keystore + a passphrase slot type rather than USB (to be specified in Phase 5).
