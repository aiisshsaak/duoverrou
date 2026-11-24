# DuoVerrou — Decentralized Backup & Sync

## 1. Today (implemented): Syncthing folders

DuoVerrou writes its encrypted backup (`DUOVERROU-<vault-id>.dvbackup`) into a folder that **Syncthing** keeps in sync between the user's own devices: device-to-device, with no DuoVerrou server and no account.

- **Detection:** DuoVerrou reads (never writes) `%LOCALAPPDATA%\Syncthing\config.xml` and offers each existing send/receive or send-only folder as a backup destination. Receive-only folders are skipped.
- **Same engine as cloud folders:** one-way from the PC, refreshed after every change, never overwrites a backup with a newer header generation (D-015).
- **Restore:** on a new PC, install Syncthing, connect it to one of your other devices, wait for the folder to arrive, then choose *Restore → From a Syncthing or cloud folder*.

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
