// DuoVerrou service worker: the only part that talks to the desktop app.
// - The page origin always comes from the browser (tab URL / sender), never
//   from page content, and the desktop checks it again.
// - Nothing secret is stored: the pairing private key is a non-extractable
//   CryptoKey in IndexedDB; passwords pass through memory only.
import { Channel, hex, loadKey, newKeyPair, pairingCode, saveKey, unhex, type Bytes } from "./crypto.js";
import { dvFill, dvFillNew, dvReadUsername, dvScanCheckout } from "./inject.js";

const HOST = "com.duoverrou.host";

// ------------------------------------------------------------------ native port, strict request → reply

let port: chrome.runtime.Port | null = null;
let waiter: { resolve: (m: any) => void; reject: (e: Error) => void } | null = null;
let chain: Promise<unknown> = Promise.resolve();
let channel: Channel | null = null;

function ensurePort(): chrome.runtime.Port {
  if (port) return port;
  const p = chrome.runtime.connectNative(HOST);
  p.onMessage.addListener((m) => { const w = waiter; waiter = null; w?.resolve(m); });
  p.onDisconnect.addListener(() => {
    if (port === p) { port = null; channel = null; }
    const w = waiter; waiter = null;
    w?.reject(new Error("DESKTOP_NOT_RUNNING"));
  });
  port = p;
  return p;
}

/** One frame out, one frame back; calls are serialised. */
function call(msg: unknown): Promise<any> {
  const run = () => new Promise<any>((resolve, reject) => {
    const p = ensurePort();
    waiter = { resolve, reject };
    p.postMessage(msg);
  });
  const next = chain.then(run, run);
  chain = next.catch(() => {});
  return next;
}

class Fail extends Error {}
function check(r: any): any {
  if (r && r.t === "error") throw new Fail(String(r.code));
  return r;
}

// ------------------------------------------------------------------ pairing and session

interface Pairing { pairing_id: string; desk_pub: string; name: string }

async function pairing(): Promise<Pairing | null> {
  const s = await chrome.storage.local.get("pairing");
  return (s.pairing as Pairing) ?? null;
}

function browserName(): string {
  const ua = navigator.userAgent;
  return /Edg\//.test(ua) ? "Microsoft Edge" : /Chrome\//.test(ua) ? "Google Chrome" : "Browser";
}

let pendingPair: { priv: CryptoKey; pub: Bytes; deskPub: Bytes } | null = null;

async function pairStart(): Promise<{ code: string }> {
  const { priv, pub } = await newKeyPair();
  const r = check(await call({ t: "pair", name: browserName(), ext_pub: hex(pub) }));
  const deskPub = unhex(r.desk_pub);
  pendingPair = { priv, pub, deskPub };
  return { code: await pairingCode(pub, deskPub) };
}

async function pairFinish(): Promise<void> {
  const pp = pendingPair;
  if (!pp) throw new Fail("BAD_REQUEST");
  pendingPair = null;
  const r = check(await call({ t: "pair_poll" })); // waits for the user's click in DuoVerrou
  await saveKey(pp.priv);
  await chrome.storage.local.set({ pairing: { pairing_id: r.pairing_id, desk_pub: hex(pp.deskPub), name: browserName() } });
  channel = null;
}

async function unpair(): Promise<void> {
  await saveKey(null);
  await chrome.storage.local.remove("pairing");
  channel = null;
}

let reqId = 0;
async function secure(req: Record<string, unknown>): Promise<any> {
  if (!channel) {
    const p = await pairing();
    const priv = await loadKey();
    if (!p || !priv) throw new Fail("NOT_PAIRED");
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    let r;
    try {
      r = check(await call({ t: "hello", pairing_id: p.pairing_id, nonce: hex(nonce) }));
    } catch (e) {
      if (e instanceof Fail && e.message === "NOT_PAIRED") await unpair(); // revoked in the desktop
      throw e;
    }
    channel = await Channel.derive(priv, unhex(p.desk_pub), nonce, unhex(r.nonce));
  }
  const ch = channel;
  const id = ++reqId;
  const plain = new TextEncoder().encode(JSON.stringify({ ...req, id }));
  const frame = await ch.seal(plain);
  plain.fill(0);
  const r = await call({ t: "msg", ...frame });
  if (r.t !== "msg") { channel = null; check(r); throw new Fail("BAD_REQUEST"); }
  const body = await ch.open(r.c, r.d);
  const out = JSON.parse(new TextDecoder().decode(body));
  body.fill(0);
  if (out.id !== id) { channel = null; throw new Fail("BAD_REQUEST"); }
  if (!out.ok) throw new Fail(String(out.error));
  return out;
}

// ------------------------------------------------------------------ tabs

async function activeTab(): Promise<{ id: number; origin: string } | null> {
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!t?.id || !t.url) return null;
  try {
    const u = new URL(t.url);
    return (u.protocol === "https:" || u.protocol === "http:") ? { id: t.id, origin: u.origin } : null;
  } catch { return null; }
}

/** The tab must still show the same origin right before anything is injected. */
async function sameOrigin(tabId: number, origin: string): Promise<boolean> {
  const t = await chrome.tabs.get(tabId);
  try { return !!t.url && new URL(t.url).origin === origin; } catch { return false; }
}

async function inject<A extends unknown[], T>(tabId: number, func: (...a: A) => T, args: A): Promise<Awaited<T> | undefined> {
  // Top frame only: never into cross-origin iframes.
  const [r] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, func, args });
  return r?.result;
}

// ------------------------------------------------------------------ detection on sites the user enabled

const pendingSubmit = new Map<number, { origin: string; mode: "new" | "change"; username: string; password: string; at: number }>();

function scriptId(origin: string) { return "detect-" + hex(new TextEncoder().encode(origin)).slice(0, 120); }

async function detectionEnabled(origin: string): Promise<boolean> {
  const list = await chrome.scripting.getRegisteredContentScripts({ ids: [scriptId(origin)] });
  return list.length > 0;
}

async function setDetection(origin: string, on: boolean): Promise<boolean> {
  const id = scriptId(origin);
  if (on) {
    if (!(await chrome.permissions.contains({ origins: [origin + "/*"] }))) return false;
    if (!(await detectionEnabled(origin))) {
      await chrome.scripting.registerContentScripts([{ id, matches: [origin + "/*"], js: ["content.js"], runAt: "document_idle", allFrames: false, persistAcrossSessions: true }]);
    }
    return true;
  }
  await chrome.scripting.unregisterContentScripts({ ids: [id] }).catch(() => {});
  await chrome.permissions.remove({ origins: [origin + "/*"] }).catch(() => false);
  return false;
}

async function sendSuggestion(s: { origin: string; mode: "new" | "change"; username: string; password: string }) {
  try {
    await secure({ type: "suggest_login", origin: s.origin, mode: s.mode, username: s.username, password: s.password });
  } finally {
    s.password = "";
  }
}

chrome.tabs.onRemoved.addListener((tabId) => { const p = pendingSubmit.get(tabId); if (p) p.password = ""; pendingSubmit.delete(tabId); });

// ------------------------------------------------------------------ messages from popup, options page and content script

const ERRORS: Record<string, string> = {
  DESKTOP_NOT_RUNNING: "Open the DuoVerrou app on this PC.",
  LOCKED: "DuoVerrou is locked. Unlock it with your USB key.",
  NOT_PAIRED: "This browser is not connected to DuoVerrou yet.",
  DENIED: "Refused in DuoVerrou.",
  NO_MATCH: "This account is not saved for this site.",
  RATE_LIMITED: "Too many requests. Try again in a moment.",
  BAD_REQUEST: "Something went wrong. Try again.",
  BUSY: "DuoVerrou is already waiting for an answer.",
};
const errMsg = (e: unknown) => {
  const code = e instanceof Error ? e.message : String(e);
  return { ok: false, code, error: ERRORS[code] ?? (code.includes("native messaging host") ? "DuoVerrou is not set up for this browser yet (Browser Extension page in the app)." : "Something went wrong. Try again.") };
};

async function handle(msg: any, sender: chrome.runtime.MessageSender): Promise<unknown> {
  // Our own pages (popup, and the options page, which opens in a tab) have
  // an extension URL; content scripts report the web page's URL instead.
  const fromExtensionPage = sender.id === chrome.runtime.id && (sender.url ?? "").startsWith(location.origin + "/");
  // Content scripts may only report what happened on their own page.
  if (!fromExtensionPage) {
    const tabId = sender.tab?.id;
    const origin = sender.origin ?? (sender.url ? new URL(sender.url).origin : "");
    if (tabId === undefined || sender.frameId !== 0 || !origin.startsWith("https://")) return { ok: false };
    if (msg.cmd === "submitted" && (msg.mode === "new" || msg.mode === "change") && typeof msg.password === "string" && msg.password && msg.password.length <= 1024) {
      const old = pendingSubmit.get(tabId); if (old) old.password = "";
      pendingSubmit.set(tabId, { origin, mode: msg.mode, username: String(msg.username ?? "").slice(0, 256), password: msg.password, at: Date.now() });
      return { ok: true };
    }
    if (msg.cmd === "outcome") {
      // The page after a submit: success if the form is gone (new page or SPA).
      const p = pendingSubmit.get(tabId);
      pendingSubmit.delete(tabId);
      if (p && p.origin === origin && msg.success === true && Date.now() - p.at < 30_000) await sendSuggestion(p).catch(() => {});
      else if (p) p.password = "";
      return { ok: true };
    }
    if (msg.cmd === "page") {
      try {
        const r = await secure({ type: "site_info", origin });
        await chrome.action.setBadgeText({ tabId, text: r.count ? String(r.count) : "" });
        await chrome.action.setBadgeBackgroundColor({ tabId, color: "#6b78f5" });
      } catch { /* locked or not paired: no badge */ }
      return { ok: true };
    }
    return { ok: false };
  }

  switch (msg.cmd) {
    case "state": {
      const p = await pairing();
      const tab = await activeTab();
      let status: any = null;
      try { status = check(await call({ t: "status" })); } catch (e) { return { ...errMsg(e), paired: !!p, tab }; }
      const base = { ok: true, paired: !!p, unlocked: !!status.unlocked, tab, detection: tab ? await detectionEnabled(tab.origin) : false };
      if (!p || !status.unlocked || !tab) return base;
      try {
        const r = await secure({ type: "list_accounts", origin: tab.origin });
        return { ...base, site: r.site, accounts: r.accounts };
      } catch (e) { return { ...base, ...errMsg(e), ok: true }; }
    }
    case "fill": {
      const tab = await activeTab();
      if (!tab || tab.origin !== msg.origin) return errMsg("BAD_REQUEST");
      const r = await secure({ type: "fill", origin: tab.origin, handle: String(msg.handle) });
      let user = String(r.username), pw = String(r.password);
      r.password = "";
      try {
        if (!(await sameOrigin(tab.id, tab.origin))) return errMsg("BAD_REQUEST");
        const res = await inject(tab.id, dvFill, [tab.origin, user, pw]);
        return res === "OK" ? { ok: true } : { ok: false, error: res === "NO_FIELD" ? "No password field found on this page." : "The page changed. Try again." };
      } finally { user = ""; pw = ""; }
    }
    case "generate": {
      const r = await secure({ type: "generate", length: Number(msg.length) || 20, symbols: msg.symbols !== false });
      const tab = await activeTab();
      if (!tab) return errMsg("BAD_REQUEST");
      let pw = String(r.password);
      try {
        const n = await inject(tab.id, dvFillNew, [tab.origin, pw]);
        if (!n) return { ok: false, error: "No new-password field found on this page." };
        // Kept in memory for "save to DuoVerrou" after the user submits.
        pendingSubmit.set(tab.id, { origin: tab.origin, mode: "new", username: "", password: pw, at: Date.now() });
        return { ok: true, filled: n };
      } finally { pw = ""; }
    }
    case "save_generated": {
      // The user says the signup worked: send the generated password with the username now on the page.
      const tab = await activeTab();
      const p = tab ? pendingSubmit.get(tab.id) : undefined;
      if (!tab || !p || p.origin !== tab.origin) return { ok: false, error: "Nothing to save for this page." };
      pendingSubmit.delete(tab.id);
      p.username = (await inject(tab.id, dvReadUsername, [tab.origin])) ?? "";
      await sendSuggestion(p);
      return { ok: true };
    }
    case "has_generated": {
      const tab = await activeTab();
      const p = tab ? pendingSubmit.get(tab.id) : undefined;
      return { ok: true, pending: !!p && p.origin === tab?.origin };
    }
    case "detection": {
      const tab = await activeTab();
      if (!tab || tab.origin !== msg.origin || !tab.origin.startsWith("https://")) return errMsg("BAD_REQUEST");
      return { ok: true, on: await setDetection(tab.origin, !!msg.on) };
    }
    case "scan_checkout": {
      const tab = await activeTab();
      if (!tab) return errMsg("BAD_REQUEST");
      return { ok: true, origin: tab.origin, scan: await inject(tab.id, dvScanCheckout, [tab.origin]) };
    }
    case "suggest_subscription": {
      const tab = await activeTab();
      if (!tab || tab.origin !== msg.origin) return errMsg("BAD_REQUEST");
      const f = msg.fields ?? {};
      await secure({
        type: "suggest_subscription", origin: tab.origin, name: String(f.name ?? "").slice(0, 200), amount: String(f.amount ?? "").slice(0, 32),
        currency: String(f.currency ?? "").slice(0, 3), unit: String(f.unit ?? "month"), count: Number(f.count) || 1,
        trial_days: f.trial_days ? Number(f.trial_days) : null,
      });
      return { ok: true };
    }
    case "open_desktop": await secure({ type: "open_desktop" }); return { ok: true };
    case "pair_start": return { ok: true, ...(await pairStart()) };
    case "pair_finish": await pairFinish(); return { ok: true };
    case "unpair": await unpair(); return { ok: true };
    case "pairing": return { ok: true, pairing: await pairing() };
    default: return errMsg("BAD_REQUEST");
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  handle(msg, sender).then(reply, (e) => reply(errMsg(e)));
  return true; // async reply
});
