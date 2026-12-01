// Cross-check: the extension's WebCrypto channel must produce exactly the
// bytes of the Rust implementation (crates/duoverrou-core/src/native.rs,
// test known_answer_vector). Run: node test/crypto.test.mjs (after build).
import assert from "node:assert/strict";
import { Channel, hex, pairingCode, unhex } from "../dist/crypto.js";

const [EXT_PUB, DESK_PUB, CODE, E0, D0] = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13|0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20|433186|24785a7570fdb149be2be201bb483efc1eedd298bda8bcb2f526a167c49468136c0ebe6415a01b3e|8a9b34ccbdaf0bc30cfded36fb83662c7ff0cef67ca3cdef75d7b08278cd29978081".split("|");
const b64u = (b) => Buffer.from(b).toString("base64url");

const extSecret = new Uint8Array(32).fill(0x11);
const priv = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "X25519", d: b64u(extSecret), x: b64u(unhex(EXT_PUB)) }, { name: "X25519" }, false, ["deriveBits"]);
// The public key WebCrypto derives from the same secret matches Rust's.
const jwk = await crypto.subtle.exportKey("jwk", await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "X25519", d: b64u(extSecret), x: b64u(unhex(EXT_PUB)) }, { name: "X25519" }, true, ["deriveBits"]));
assert.equal(hex(Buffer.from(jwk.x, "base64url")), EXT_PUB);

assert.equal(await pairingCode(unhex(EXT_PUB), unhex(DESK_PUB)), CODE, "pairing code");

const ch = await Channel.derive(priv, unhex(DESK_PUB), new Uint8Array(32).fill(0x33), new Uint8Array(32).fill(0x44));
const sealed = await ch.seal(new TextEncoder().encode('{"type":"status","id":1}'));
assert.deepEqual(sealed, { c: 0, d: E0 }, "extension → desktop ciphertext");
assert.equal(new TextDecoder().decode(await ch.open(0, D0)), '{"id":1,"ok":true}', "desktop → extension");
await assert.rejects(ch.open(0, D0), "replay refused");

// Tampering and a wrong counter are refused.
const ch2 = await Channel.derive(priv, unhex(DESK_PUB), new Uint8Array(32).fill(0x33), new Uint8Array(32).fill(0x44));
const bad = D0.slice(0, -2) + (D0.endsWith("00") ? "01" : "00");
await assert.rejects(ch2.open(0, bad), "tampered");
await assert.rejects(ch2.open(1, D0), "wrong counter");
console.log("extension crypto matches the Rust implementation");
