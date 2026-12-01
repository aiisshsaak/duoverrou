# DuoVerrou — Decentralized Backup & Sync

## 1. Today (implemented): Syncthing built into DuoVerrou

The installer ships the official Syncthing release (pinned version, signature-verified at build time, SHA-256 re-checked before every launch). Nothing has to be installed separately.

- **Opt-in:** *Backups → Sync backups between my devices*. Off until the user turns it on, because it opens network connections.
- **Private instance:** its own home folder (`<data dir>\syncthing`), its own random loopback-only GUI port and API key, separate from any Syncthing the user runs. DuoVerrou drives it through the local REST API only.
- **Settings applied:** no usage reports, no crash reports, no self-upgrade (Syncthing updates arrive with DuoVerrou updates), no browser, no UPnP/NAT-PMP router port mapping, and a random web-interface password (without it any local process could drive Syncthing through the GUI's CSRF token).
- **Shared folder:** `DuoVerrou Backups` (`<data dir>\Synced backups`), send/receive with simple versioning (last 10 versions), added automatically as a backup folder.
- **Background:** keeps running after DuoVerrou closes, and starts at Windows sign-in (`HKCU\…\Run\DuoVerrou Sync`). The entry runs `duoverrou-desktop.exe --start-sync <data dir>`, which re-checks the Syncthing hash before starting it. Turning sync off stops it and removes the entry.
- **Pairing:** the app shows this PC's device ID and QR code; the user adds the other device's ID, or accepts a device asking to connect. Once a vault exists, pairing changes need the vault unlocked. Before a vault exists (restoring a new PC) they are allowed.
- **Restore on a new PC:** *Restore → From another of my devices*: turn on sync, pair, wait for the backup, *Restore from the synced backup*.
- **Tested:** two private instances on one PC pair and sync a synthetic backup file (`two_instances_pair_and_sync_a_backup`, ignored by default). Not tested: a phone, two physical PCs, networks behind NAT.

## 1b. Also supported: your own Syncthing folders

DuoVerrou writes its encrypted backup (`DUOVERROU-<vault-id>.dvbackup`) into a folder that **Syncthing** keeps in sync between the user's own devices: device-to-device, with no DuoVerrou server and no account.

- **Detection:** DuoVerrou reads (never writes) `%LOCALAPPDATA%\Syncthing\config.xml` and offers each existing send/receive or send-only folder as a backup destination. Receive-only folders are skipped.
- **Same engine as cloud folders:** one-way from the PC, refreshed after every change, never overwrites a backup with a newer header generation (D-015).
- **Restore:** wait for the folder to arrive, then choose *Restore → From a cloud folder* and pick it.

### Recommended Syncthing setup (shown in the app)

| Device | Folder type | Why |
|---|---|---|
| This PC (vault owner) | **Send Only** | Other devices can't change or delete the backup on the PC |
| Phone / other computers | **Receive Only** + **File Versioning** | A deletion or ransomware on the PC can't wipe older copies |
| A friend's / family device | **Receive Encrypted** ("untrusted device") | They store an extra copy they can't even list by name |

### What is and isn't decentralized

- **File contents** travel only between your devices, encrypted twice: DuoVerrou's encryption, plus Syncthing's TLS.
- **By default Syncthing uses community discovery and relay servers** to help devices find each other across networks. These see device IDs, IP addresses and encrypted traffic, never file contents. They can be turned off (local network only, or your own discovery/relay server) at the cost of convenience.

## 2. Later (design only): built-in peer-to-peer sync (M7)

Goal: DuoVerrou devices sync directly, without Syncthing.

- **Transport:** QUIC with hole punching and relay fallback (candidates: `iroh`, `libp2p`), authenticated by per-device Ed25519 keys.
- **Pairing:** QR code / 6-word code shown on an unlocked device; the new device must also present a valid USB key + passphrase unlock before receiving anything.
- **Data:** the encrypted vault file and header only. Peers never see keys. Since the transport is already encrypted, the vault stays doubly protected.
- **Conflicts:** move from "one primary PC" to per-record version vectors (records are already independently encrypted and id-bound), with last-writer-wins per record and an explicit conflict view.
- **Revocation:** revoking a device removes its peer key, and rotates the VEK as today.

Not chosen: IPFS, Arweave, Filecoin, Storj, Sia. They need wallets or payment, keep data only while pinned, or make every old copy permanent and undeletable (old copies stay openable by keys valid at that time). See D-018.
