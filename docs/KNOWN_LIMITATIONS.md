# VAULTKEY — Known Limitations

Stated plainly so that nobody relies on a protection VAULTKEY does not provide.

## Cryptographic / hardware

1. **USB keys are copyable.** A key file can be copied without trace; a clone unlocks exactly like the original (`cloned_key_file_unlocks_identically` test). Detection of clones is impossible on ordinary mass-storage drives. Mitigation: passphrase is always required; revocation rotates the vault key.
2. **Offline passphrase guessing is possible for someone holding a key file *and* a vault copy** (e.g. a stolen recovery USB, which carries both). Protection then rests on passphrase strength and Argon2id cost (512 MiB, ≥ 1 s per guess on the reference machine). This is the low-entropy-PSK caveat of RFC 9180 §9.5.
3. **The recovery code is a single factor.** Anyone with the code and a vault copy has full access. Keep it on paper, away from USB keys.
4. **Revocation is not retroactive.** A revoked party keeps whatever they could already decrypt (e.g. an old backup).
5. **Rollback:** an attacker who can replace the vault file can roll it back to an older (still valid) state. Detection via generation pinning on USB keys is planned (M4).

## Endpoint

6. **Malware on the computer defeats VAULTKEY** while it is in use: keyloggers capture the passphrase, same-user malware can read process memory and copy the key file when inserted.
7. **Memory hygiene is best effort.** Keys use `zeroize`, but the OS may copy memory to swap, hibernation files or crash dumps; the WebView process holds revealed values while displayed. `VirtualLock` and crash-dump suppression are planned.
8. **Screens are not private.** Revealed passwords can be captured by screenshots, screen sharing or recording software.
9. **Windows lock detection** uses the input-desktop probe; the UAC secure desktop also triggers a lock (deliberately conservative).
10. **Settings file is unprotected** (`settings.json`, lock timeouts). Same-user malware could weaken it — covered by limitation 6.

## Product

11. No clipboard copy and no browser autofill yet: until the Phase 3 extension, passwords are revealed and typed manually.
12. Passphrase generator, import/export, sync, email OAuth, aliases and passkeys are not implemented (shown as Prototype or Planned in the GUI).
13. Password strength is a conservative heuristic, not zxcvbn.
14. Removable-drive discovery is Windows-only; macOS/Linux enumeration is pending.
15. Unsigned development builds; code signing and update signing are Phase 6.
