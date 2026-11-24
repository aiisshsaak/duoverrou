# DuoVerrou — USB Device Specification

## 1. Principles

- Works with any ordinary USB mass-storage drive (FAT32/exFAT/NTFS). No proprietary hardware.
- A USB drive is treated as **copyable storage**, never as a secure element. Nothing is derived from serial numbers, volume labels, filesystem UUIDs or drive letters.
- Security = (key file on USB) **AND** (master passphrase). Either alone is insufficient.
- Cloned key files **cannot be reliably detected**. The defence against a leaked copy is revocation (which rotates the vault key).

## 2. Roles

| Role | Purpose | Unlocks with passphrase | Holds backup |
|---|---|---|---|
| `master` (USB 01) | Everyday use | Yes | Optional |
| `backup` (USB 02) | Independent spare, stored elsewhere | Yes | Optional |
| `recovery_usb` (USB 03) | Offline emergency: own slot + encrypted vault backup | Yes | **Yes** (always) |
| `recovery_code` | Paper code, not a USB | No passphrase needed | n/a |

Ordinary login needs exactly **one** active USB slot + passphrase. Any number of USB slots may be active at once (limit 16 in v1).

## 3. Key file format (`\DUOVERROU\<vault_id_hex>.dvkey`, 128 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `"DVUSBKEY"` |
| 8 | 2 | format version (u16 BE) = 1 |
| 10 | 1 | role byte |
| 11 | 1 | reserved (0) |
| 12 | 16 | vault_id |
| 28 | 16 | slot_id |
| 44 | 32 | X25519 private key (random) |
| 76 | 8 | `seen_generation` (u64 BE): highest vault generation this key has seen — rollback pin (crypto spec §5.7) |
| 84 | 12 | reserved (0) |
| 96 | 32 | SHA-256 of bytes 0..96 (corruption check only) |

Bytes 0..76 are the key's **identity** and never change after enrolment. The pin is rewritten atomically (temp + rename + read-back) whenever the vault generation passes it; it only ever rises.

The file is **not** encrypted: encrypting it with the passphrase would add nothing (the passphrase is already the second factor in HPKE PSK mode) and would make the integrity check impossible without the passphrase. The checksum detects corruption/truncation only; it is not an authenticity mechanism.

Multiple vaults can share one USB (one file per vault id).

## 4. Enrollment protocol

Preconditions: vault unlocked; user re-enters passphrase.

1. User selects a removable drive in the GUI (list from `GetLogicalDrives` + `GetDriveTypeW == DRIVE_REMOVABLE`; drives already holding a key file for this vault are flagged).
2. Refuse if the target drive is the one currently authorising the session (prevents two slots on one stick) unless the user explicitly creates a second file — not supported in v1.
3. Generate `sk` from OsRng; compute `pk`.
4. Write `<vault_id>.dvkey.tmp`, flush, rename to `.dvkey`; read back; verify checksum and `pk` derivation.
5. In one SQLite transaction: HPKE-seal VEK to `pk` with `K_pw`; append slot; generation+1; MAC; update encrypted registry (label, role, enrolled_at).
6. For `recovery_usb`: additionally write `<vault_id>.dvbackup` (SQLite online backup of the vault, post-commit) and verify it opens with this USB.
7. Show success + reminder about physical storage location.

Failure between 4 and 5 leaves an orphan key file that matches no slot — harmless, reported as "unknown key" on next scan.

## 5. Detection and removal locking

- The unlocked session records the key file path and the SHA-256 of its identity bytes (0..76), so pin updates are not mistaken for a swap.
- A watcher polls every **250 ms**: if the file is missing, invalid, or its identity changed (confirmed by one re-check 60 ms later, to absorb the app's own atomic pin rewrite) → `Session::lock()` (VEK zeroized) and the GUI returns to the lock screen.
- Phase 2.1: supplement polling with `WM_DEVICECHANGE` (`DBT_DEVICEREMOVECOMPLETE`) for sub-100 ms response; polling remains the fallback.

## 6. Integrity checks ("USB health")

Per key file: magic, version, checksum, vault id match, slot exists, slot active, `pk` matches. Reported in the USB Devices screen as *Healthy / Corrupted / Revoked / Unknown vault / Orphan*. A passing check **does not** prove the drive is the original (clones pass too).

## 7. Revocation

1. User selects a slot (USB need not be present) → confirms → re-enters passphrase.
2. Slot status → `revoked`, envelope erased, **VEK rotated** and all records re-encrypted, remaining slots re-sealed (cryptographic spec §5.3).
3. If the revoked USB is inserted, offer to delete its key file (best effort: flash wear-levelling means deleted data may persist on the chip).
4. Warn: "If someone may also know your passphrase, change it now."
5. Refuse to revoke the last active USB slot unless a recovery code slot exists (prevents self-lockout); refuse to revoke the slot authorising the current session (use another USB to do that).

## 8. Replacement / re-enrollment

Replacement = enroll new USB (§4) + revoke old (§7). Re-enrolling the *same physical* drive always creates a **new** slot with a new key; a revoked slot is never reactivated.

## 9. Encrypted USB backups

`.dvbackup` is a byte-consistent SQLite copy of the vault — ciphertext only. Backups made before a rotation remain decryptable by the slots valid at that time; the GUI shows backup age and warns when a backup predates the latest rotation.

## 10. Risks of copying key files (user-facing text)

> Your USB key is a normal file. Anyone who copies it gets one of your two factors. Never copy `\DUOVERROU\` to your computer or cloud storage. If you think a key was copied, revoke that USB in **USB Devices** — this re-encrypts your vault so every copy stops working.
