// Pairing and channel crypto. Mirrors crates/duoverrou-core/src/native.rs
// exactly (tested against it). WebCrypto only; the private key is created
// non-extractable and kept in IndexedDB (never in chrome.storage).

const enc = new TextEncoder();
/** Bytes backed by a plain ArrayBuffer (what WebCrypto accepts). */
export type Bytes = Uint8Array<ArrayBuffer>;

export function hex(b: ArrayBuffer | Bytes): string {
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
export function unhex(s: string): Bytes {
  if (!/^([0-9a-f]{2})*$/i.test(s)) throw new Error("BAD_REQUEST");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const concat = (...parts: Bytes[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

export async function newKeyPair(): Promise<{ priv: CryptoKey; pub: Bytes }> {
  const kp = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { priv: kp.privateKey, pub };
}

/** Six-digit code both sides show during pairing. */
export async function pairingCode(extPub: Bytes, deskPub: Bytes): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(enc.encode("DUOVERROU/v1/pair-code"), extPub, deskPub)));
  const v = ((h[0] << 24) >>> 0) + (h[1] << 16) + (h[2] << 8) + h[3];
  return String(v % 1_000_000).padStart(6, "0");
}

function counterBytes(c: bigint): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, c);
  return b;
}

/** Encrypted, counter-protected channel (extension side). */
export class Channel {
  private sendCtr = 0n;
  private recvCtr = 0n;
  private constructor(private sendKey: CryptoKey, private recvKey: CryptoKey) {}

  static async derive(priv: CryptoKey, deskPub: Bytes, extNonce: Bytes, deskNonce: Bytes): Promise<Channel> {
    const peer = await crypto.subtle.importKey("raw", deskPub, { name: "X25519" }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: peer }, priv, 256));
    if (shared.every((x) => x === 0)) throw new Error("BAD_KEY");
    const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    shared.fill(0);
    const salt = concat(extNonce, deskNonce);
    const key = (label: string) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode("DUOVERROU/v1/native" + label) },
      ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
    return new Channel(await key("/e2d"), await key("/d2e"));
  }

  private static iv(c: bigint) { return concat(new Uint8Array(4), counterBytes(c)); }
  private static aad(dir: string, c: bigint) { return concat(enc.encode("DV1" + dir), counterBytes(c)); }

  async seal(plain: Bytes): Promise<{ c: number; d: string }> {
    const c = this.sendCtr++;
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: Channel.iv(c), additionalData: Channel.aad("E", c) }, this.sendKey, plain);
    return { c: Number(c), d: hex(ct) };
  }

  /** The counter must be exactly the next one: replays and reordering fail. */
  async open(c: number, d: string): Promise<Bytes> {
    if (BigInt(c) !== this.recvCtr) throw new Error("BAD_COUNTER");
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Channel.iv(this.recvCtr), additionalData: Channel.aad("D", this.recvCtr) }, this.recvKey, unhex(d));
    this.recvCtr++;
    return new Uint8Array(pt);
  }
}

// ------------------------------------------------------------------ key storage (IndexedDB, non-extractable CryptoKey)

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open("duoverrou", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
export async function saveKey(priv: CryptoKey | null): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => {
    const t = d.transaction("keys", "readwrite");
    if (priv) t.objectStore("keys").put(priv, "device"); else t.objectStore("keys").delete("device");
    t.oncomplete = () => res();
    t.onerror = () => rej(t.error);
  });
}
export async function loadKey(): Promise<CryptoKey | null> {
  const d = await db();
  return new Promise((res, rej) => {
    const r = d.transaction("keys").objectStore("keys").get("device");
    r.onsuccess = () => res((r.result as CryptoKey) ?? null);
    r.onerror = () => rej(r.error);
  });
}
