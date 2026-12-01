# DuoVerrou — Known Limitations

Stated plainly so that nobody relies on a protection DuoVerrou does not provide.

## Cryptographic / hardware

1. **USB keys are copyable.** A key file can be copied without trace; a clone unlocks exactly like the original (`cloned_key_file_unlocks_identically` test). Detection of clones is impossible on ordinary mass-storage drives. Mitigation: passphrase is always required; revocation rotates the vault key.
2. **Offline passphrase guessing is possible for someone holding a key file *and* a vault copy** (e.g. a stolen recovery USB, which carries both). Protection then rests on passphrase strength and Argon2id cost (512 MiB, ≥ 1 s per guess on the reference machine). This is the low-entropy-PSK caveat of RFC 9180 §9.5.
3. **The recovery code is a single factor.** Anyone with the code and a vault copy has full access. Keep it on paper, away from USB keys.
4. **Revocation is not retroactive.** A revoked party keeps whatever they could already decrypt (e.g. an old backup).
5. **Rollback is detected, not prevented, and only with a witness.** USB keys pin the newest version they saw, and backups carry their version, so an older vault file is refused (until the user accepts) whenever one of them is present. An attacker who replaces the vault file *and* every key and backup with older copies is not detected. The pin is not authenticated; someone holding the key can lower it. Accepting the warning is the user's choice; newer backups are then kept aside as `*.kept-g<N>.dvbackup` files, not deleted.

6a. **Cloud folder backups keep history.** OneDrive/Drive/Dropbox retain old versions; an old version can be opened by any USB key that was valid when it was written (plus the passphrase). Revocation does not reach those copies.
6b. **Backups are one-way from a single primary PC.** Using the same vault on two PCs is not supported; edits on a second PC are not merged.
6d. **Syncthing defaults:** discovery/relay servers see device IDs, IP addresses and encrypted traffic (not contents). A folder left as Send & Receive everywhere propagates deletions; the app recommends Send Only on the PC and Receive Only + versioning elsewhere.
6c. **Long-term "store now, decrypt later":** the recovery-code slot uses classical X25519 only. A future quantum computer could open long-retained cloud copies via that slot (USB slots additionally need the Argon2id passphrase). Upgrade to hybrid ML-KEM/X-Wing HPKE is planned before recommending cloud backups for decades-long retention.

## Endpoint

6. **Malware on the computer defeats DuoVerrou** while it is in use: keyloggers capture the passphrase, same-user malware can read process memory and copy the key file when inserted.
7. **Memory hygiene is best effort.** Keys use `zeroize`, but the OS may copy memory to swap, hibernation files or crash dumps; the WebView process holds revealed values while displayed. `VirtualLock` and crash-dump suppression are planned.
8. **Screens are not private.** Revealed passwords can be captured by screenshots, screen sharing or recording software.
9. **Windows lock detection** uses the input-desktop probe; the UAC secure desktop also triggers a lock (deliberately conservative).
10. **Settings file is unprotected** (`settings.json`, lock timeouts). Same-user malware could weaken it — covered by limitation 6.

## Product

11. No clipboard copy and no browser autofill yet: until the Phase 3 extension, passwords are revealed and typed manually.
12. Passphrase generator, import/export, full vault sync, email OAuth, aliases and passkeys are not implemented (shown as Coming soon or Planned in the GUI). Device sync covers encrypted backups only.
13. Password strength is a conservative heuristic, not zxcvbn.
14. Removable-drive discovery is Windows-only; macOS/Linux enumeration is pending.
15. Unsigned development builds; code signing and update signing are Phase 6.
16. **Leak check:** off by default; when on, api.pwnedpasswords.com learns that this IP asked about some 5-character hash prefixes (not which password). It only finds passwords already in its list.
17. **Bundled Syncthing** is only as up to date as the DuoVerrou release that shipped it, and while sync is on it listens on the network (Windows may ask to allow it through the firewall). Syncthing's public discovery and relay servers see device IDs and IP addresses, never file contents. Uninstalling DuoVerrou does not remove the sign-in entry unless sync was turned off first. Router port mapping (UPnP) is off, so connections across networks may rely on relays.
18. **Backup version numbers are not authenticated until unlock.** Anyone who can write to a backup folder or a paired Syncthing device can plant a file claiming a newer version and trigger the rollback alarm. Absurd values are now ignored (DV-02), and a forged copy can never be opened, but a plausible forged number still causes a false alarm (availability only).
19. **An operation already authorised finishes after a lock request.** Locking waits for an in-flight command (e.g. a reveal that is verifying the passphrase, about 1 s), then the session is dropped. Every later command is refused.
20. **Secrets crossing the IPC boundary** (passphrases typed in the UI, revealed passwords) pass through JSON buffers in the WebView and Tauri that are not zeroized. Zeroization in Rust is best effort.
21. **Memory hygiene on Windows:** keys are not locked in RAM (`VirtualLock`) and the process is not excluded from Windows Error Reporting, so key material can reach the pagefile, the hibernation file or a crash dump.
