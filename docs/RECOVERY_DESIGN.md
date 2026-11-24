# DuoVerrou — Emergency Recovery Design

## 1. Recovery material created at vault setup

| Material | Where | Grants |
|---|---|---|
| Recovery code | Printed / written on paper, shown **once** at setup | Full unlock **without** passphrase or USB (given a vault copy) |
| Recovery USB (USB 03) | Separate physical location | Own slot (needs passphrase) + encrypted `.dvbackup` |
| Backup USB (USB 02) | Separate physical location | Own slot (needs passphrase) |

Recovery code format: 32 random bytes (X25519 private key) + 2-byte checksum (first 2 bytes of SHA-256 over `"DUOVERROU/v1/recovery-code" || key`), Base32 (RFC 4648, no padding) = 55 chars, shown in groups of 5: `DVR1-XXXXX-XXXXX-…`. The checksum catches typos before an expensive unlock attempt; it reduces nothing of the 256-bit strength.

The setup wizard requires the user to **re-type** at least the first and last group to confirm they wrote it down.

## 2. Scenarios and procedures

| # | Situation | Have | Procedure | Tested by |
|---|---|---|---|---|
| R1 | Lost master USB | backup USB + passphrase | Unlock with backup → enrol new USB → revoke lost one | `backup_usb_unlocks_independently`, `revoked_slot_cannot_unlock` |
| R2 | Forgot passphrase | recovery code + vault (local or `.dvbackup`) | "I forgot my passphrase" → enter code → set new passphrase (re-seals all USB slots, no USB needed) → rotate recovery code | `recovery_code_unlock_and_passphrase_reset` |
| R3 | Computer lost/destroyed | recovery USB + passphrase | On clean PC: "Restore from recovery USB" → copies `.dvbackup` to app data → unlock with recovery USB | `restore_from_recovery_usb_on_clean_machine` |
| R4 | Computer lost **and** passphrase forgotten | recovery USB (backup only) + recovery code | Restore `.dvbackup` → unlock with code → new passphrase | `restore_backup_then_recovery_code` |
| R5 | All USBs lost | recovery code + local vault | Unlock with code → enrol new USBs → revoke all old slots | `recovery_code_unlock_and_passphrase_reset` |
| R6 | Recovery code exposed | any valid slot | Rotate recovery code (new keypair, old slot revoked, VEK rotated) | `rotate_recovery_code` |
| R3b | Computer lost/wiped, cloud backup enabled | cloud account + any USB key + passphrase (or recovery code) | On clean PC: sign in to the cloud app, "Restore → From a cloud folder", then unlock | `folder_backup_roundtrip_and_no_plaintext` |
| R7 | **Everything lost** (all valid USBs or passphrase, **and** recovery code) | — | **No recovery is possible.** | — |

## 3. R7 — no backdoor

There is no administrator key, no developer escrow, no server-side reset. Vault data is encrypted under a key that can only be reached through the slots in the header. The setup wizard states this in plain language and requires an explicit acknowledgement:

> If you lose your passphrase **and** your recovery code, or lose **all** your USB keys **and** your recovery code, nobody — including DuoVerrou's developers — can recover your data.

## 4. Freshness of backups

Since D-015, backups refresh automatically: enrolled backup/recovery USB keys are updated within seconds of being plugged in while the vault is unlocked, and chosen cloud folders after every change. The master key is only used if the user opts in (D-016). A backup whose header generation is higher than the PC's is never overwritten.

`.dvbackup` is a point-in-time copy. The Backups screen shows its date and generation, and warns when the live vault has a higher generation (newer entries/rotations missing). Restoring an old backup restores old data and old slots: after restore the app immediately prompts to review USB devices.

## 5. Recovery drill

Settings → *Recovery drill* (Phase 2.2) verifies the recovery code against the header **without** unlocking (HPKE open in a scratch buffer, immediately zeroized) and verifies each inserted USB's health, so users can test recovery material periodically without risk.
