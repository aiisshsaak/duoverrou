# DuoVerrou — Product Requirements

> ONE IDENTITY. ONE VAULT. MULTIPLE PHYSICAL USB KEYS. NO PASSWORD CHAOS.

## 1. Users

Primary persona: a non-technical person who wants every account, password and email identity in one place, protected by something they know (passphrase) and something they have (an ordinary USB stick). They must never need a terminal or a configuration file.

## 2. Principles

1. Security first, honesty always: never claim protections we don't provide (e.g. uncloneable USB, guaranteed memory erasure, protection from malware).
2. Zero knowledge: no server, developer or host can read vault data or reset access.
3. Works with any USB stick under €10; no proprietary hardware.
4. Effortless: the GUI is the product. Every implemented feature is reachable from the GUI.
5. Implemented vs prototype is always visible (badges: **Live / Partial / Prototype**).

## 3. Functional requirements

| ID | Requirement | Phase | Status |
|---|---|---|---|
| FR-01 | Create vault with random 256-bit VEK, master USB, passphrase, paper recovery code | 1 | Live |
| FR-02 | Unlock with any active USB key + passphrase | 1 | Live |
| FR-03 | Enrol backup and recovery USB keys independently | 1 | Live |
| FR-04 | Revoke a USB key; rotate VEK and re-encrypt on revocation | 1 | Live |
| FR-05 | Recovery code unlock; passphrase reset without USB keys | 1 | Live |
| FR-06 | Encrypted backup on recovery USB; restore on a clean computer | 1 | Live |
| FR-07 | Lock on USB removal | 1/2 | Live |
| FR-08 | Lock on inactivity, OS session lock, sleep, app exit, manual button | 2 | Live (Windows) |
| FR-09 | Entries: name, exact domain, username, password, email, notes, recovery codes, 2FA info, dates, history, classification, category, renewal period | 2 | Live |
| FR-10 | Password generator; weak / reused / expired detection | 2 | Live |
| FR-11 | Reveal disabled by default, timed, hides on focus loss, re-auth after window, no clipboard | 2 | Live |
| FR-12 | Passphrase generator (EFF wordlist) | 2 | Planned |
| FR-13 | Import (Bitwarden JSON, 1Password 1PUX, KeePass XML, Chrome CSV) and authenticated encrypted export | 2 | Planned |
| FR-14 | Chromium MV3 extension with exact-domain autofill via native messaging | 3 | Planned (spec written) |
| FR-15 | Email: address overview from vault | 4 | Live |
| FR-16 | Email: OAuth connections (Gmail, Outlook), aliases via provider APIs | 4 | Prototype UI |
| FR-17 | Passkeys via OS / browser WebAuthn APIs | 4 | Prototype UI |
| FR-18 | Optional zero-knowledge sync, device registration, revocation | 5 | Planned |
| FR-19 | Security dashboard and recommendations | 2 | Live |

## 4. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-01 | Unlock completes in ≤ 3 s on reference hardware (Argon2id ≥ 1 s by design). |
| NFR-02 | USB removal locks within 500 ms (polling 250 ms). |
| NFR-03 | No plaintext secret in database, logs, telemetry (none exists), crash output. Verified by test `no_plaintext_on_disk`. |
| NFR-04 | All crypto from maintained, reviewed crates; versions pinned in `Cargo.lock` / `package-lock.json`. |
| NFR-05 | Windows 10/11 x64 first; core portable to macOS/Linux/Android/iOS. |
| NFR-06 | Accessible: keyboard navigation, visible focus, contrast ≥ 4.5:1 for body text. |

## 5. Out of scope (v1)

Own mail server; proprietary passkey protocol; cloud-hosted recovery; any administrator reset.
