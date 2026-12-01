//! One browser connection (one native-host process), handled on its own
//! thread. Strict request → reply: every frame gets exactly one answer.
//!
//! Plain frames (before the channel exists):
//!   host{origin}            first frame, written by our own host process
//!   status                  → locked / unlocked
//!   pair{name, ext_pub}     → pair_wait{desk_pub}   (needs an unlocked vault)
//!   pair_poll               → paired{pairing_id} | error   (waits for the user)
//!   hello{pairing_id, nonce}→ hello_ok{nonce}        (needs an unlocked vault)
//! Encrypted frames afterwards:
//!   msg{c, d}  with d = AES-256-GCM(JSON request), answered by msg{c, d}.
//!
//! Errors carry a code only (NOT_PAIRED, LOCKED, DENIED, NO_MATCH,
//! RATE_LIMITED, BAD_REQUEST, BUSY): never a path, an id or a secret.

use std::collections::HashMap;
use std::fs::File;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tauri::AppHandle;
use zeroize::Zeroizing;

use duoverrou_core::domains::{match_account, parse_origin};
use duoverrou_core::entry::Classification;
use duoverrou_core::generator::{generate_password, GeneratorOptions};
use duoverrou_core::native::{new_pairing_secret, pairing_code, read_frame, write_frame, x25519_public, Channel, Side, MAX_REPLY, MAX_REQUEST};

use super::{broker, PromptKind, SuggestMode};
use crate::state::Shared;

const HANDLE_TTL: Duration = Duration::from_secs(300);
const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
const FILL_TIMEOUT: Duration = Duration::from_secs(60);
const RATE_PER_SEC: f64 = 20.0;

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
enum Plain {
    Host { origin: String },
    Status,
    Pair { name: String, ext_pub: String },
    PairPoll,
    Hello { pairing_id: String, nonce: String },
    Msg { c: u64, d: String },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Req {
    Status { id: u32 },
    SiteInfo { id: u32, origin: String },
    ListAccounts { id: u32, origin: String },
    Fill { id: u32, origin: String, handle: String },
    Generate { id: u32, length: Option<usize>, symbols: Option<bool> },
    SuggestLogin { id: u32, origin: String, mode: SuggestMode, username: String, password: String },
    SuggestSubscription { id: u32, origin: String, name: String, amount: String, currency: String, unit: String, count: u16, trial_days: Option<u16> },
    OpenDesktop { id: u32 },
}

struct Conn {
    shared: Shared,
    app: AppHandle,
    browser: String,
    channel: Option<Channel>,
    pending_pair: Option<(String, [u8; 32], Zeroizing<[u8; 32]>)>,
    /// One-time handles given out by list_accounts: handle → (entry id, host, issued).
    handles: HashMap<String, (String, String, Instant)>,
    tokens: f64,
    last: Instant,
}

fn err(code: &str) -> Value {
    json!({ "t": "error", "code": code })
}

fn key32(hex_str: &str) -> Option<[u8; 32]> {
    hex::decode(hex_str).ok()?.try_into().ok()
}

fn browser_name(origin: &str) -> String {
    // Chrome and Edge share extension ids; the name is informational only.
    let _ = origin;
    "Browser".into()
}

pub fn handle(mut file: File, shared: Shared, app: AppHandle) {
    // 1. Our host process says which extension launched it; only pinned ids.
    let first = match read_frame(&mut file, MAX_REQUEST) {
        Ok(Some(f)) => f,
        _ => return,
    };
    let origin = match serde_json::from_slice::<Plain>(&first) {
        Ok(Plain::Host { origin }) => origin,
        _ => return,
    };
    let id = origin.trim_start_matches(super::host::ORIGIN_PREFIX).trim_end_matches('/');
    if !super::allowed_extension_ids().contains(&id) {
        let _ = write_frame(&mut file, err("DENIED").to_string().as_bytes(), MAX_REPLY);
        return;
    }
    if write_frame(&mut file, json!({ "t": "ready" }).to_string().as_bytes(), MAX_REPLY).is_err() {
        return;
    }
    let mut c = Conn {
        shared,
        app,
        browser: browser_name(&origin),
        channel: None,
        pending_pair: None,
        handles: HashMap::new(),
        tokens: RATE_PER_SEC,
        last: Instant::now(),
    };
    loop {
        let frame = match read_frame(&mut file, MAX_REQUEST) {
            Ok(Some(f)) => f,
            _ => return,
        };
        let (reply, keep) = c.on_frame(&frame);
        let bytes = Zeroizing::new(reply.to_string().into_bytes());
        if write_frame(&mut file, &bytes, MAX_REPLY).is_err() || !keep {
            return;
        }
    }
}

impl Conn {
    fn unlocked(&self) -> bool {
        self.shared.lock_inner().session.is_some()
    }

    fn rate_ok(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * RATE_PER_SEC).min(RATE_PER_SEC);
        self.last = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    /// Returns (reply, keep the connection open).
    fn on_frame(&mut self, frame: &[u8]) -> (Value, bool) {
        if !self.rate_ok() {
            return (err("RATE_LIMITED"), true);
        }
        let Ok(msg) = serde_json::from_slice::<Plain>(frame) else { return (err("BAD_REQUEST"), false) };
        match msg {
            Plain::Host { .. } => (err("BAD_REQUEST"), false),
            Plain::Status => (json!({ "t": "status", "unlocked": self.unlocked() }), true),
            Plain::Pair { name, ext_pub } => (self.pair(&name, &ext_pub), true),
            Plain::PairPoll => (self.pair_poll(), true),
            Plain::Hello { pairing_id, nonce } => (self.hello(&pairing_id, &nonce), true),
            Plain::Msg { c, d } => {
                let Some(ch) = self.channel.as_mut() else { return (err("NOT_PAIRED"), false) };
                let Some(ct) = hex::decode(&d).ok() else { return (err("BAD_REQUEST"), false) };
                // Any failure here (replay, reorder, tampering) ends the connection.
                let Ok(pt) = ch.open(c, &ct) else { return (err("BAD_REQUEST"), false) };
                let reply = match serde_json::from_slice::<Req>(&pt) {
                    Ok(req) => self.request(req),
                    Err(_) => json!({ "ok": false, "error": "BAD_REQUEST" }),
                };
                let plain = Zeroizing::new(reply.to_string().into_bytes());
                let ch = self.channel.as_mut().expect("channel checked above");
                match ch.seal(&plain) {
                    Ok((c, ct)) => (json!({ "t": "msg", "c": c, "d": hex::encode(ct) }), true),
                    Err(_) => (err("BAD_REQUEST"), false),
                }
            }
        }
    }

    // ---------------------------------------------------------------- pairing

    fn pair(&mut self, name: &str, ext_pub: &str) -> Value {
        if !self.unlocked() {
            return err("LOCKED");
        }
        let Some(ext_pub) = key32(ext_pub) else { return err("BAD_REQUEST") };
        let secret = new_pairing_secret();
        let desk_pub = x25519_public(&secret);
        let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
        self.pending_pair = Some((if name.trim().is_empty() { self.browser.clone() } else { name }, ext_pub, secret));
        json!({ "t": "pair_wait", "desk_pub": hex::encode(desk_pub) })
    }

    fn pair_poll(&mut self) -> Value {
        let Some((name, ext_pub, secret)) = self.pending_pair.take() else { return err("BAD_REQUEST") };
        let code = pairing_code(&ext_pub, &x25519_public(&secret));
        let view = super::PromptView {
            id: String::new(),
            kind: PromptKind::Pair,
            browser: name.clone(),
            site: String::new(),
            account: String::new(),
            code,
        };
        if !broker().ask(&self.app, view, PAIR_TIMEOUT) {
            return err("DENIED");
        }
        let mut g = self.shared.lock_inner();
        let Some(s) = g.session.as_mut() else { return err("LOCKED") };
        match s.pair_browser(&name, &ext_pub, &secret) {
            Ok(id) => json!({ "t": "paired", "pairing_id": id }),
            Err(_) => err("DENIED"),
        }
    }

    fn hello(&mut self, pairing_id: &str, nonce: &str) -> Value {
        let Some(ext_nonce) = key32(nonce) else { return err("BAD_REQUEST") };
        let keys = {
            let g = self.shared.lock_inner();
            let Some(s) = g.session.as_ref() else { return err("LOCKED") };
            s.pairing_keys(pairing_id)
        };
        let Ok((secret, ext_pub)) = keys else { return err("NOT_PAIRED") };
        let desk_nonce: [u8; 32] = duoverrou_core::crypto::random_array();
        match Channel::derive(Side::Desktop, &secret, &ext_pub, &ext_nonce, &desk_nonce) {
            Ok(ch) => {
                self.channel = Some(ch);
                self.handles.clear();
                json!({ "t": "hello_ok", "nonce": hex::encode(desk_nonce) })
            }
            Err(_) => err("NOT_PAIRED"),
        }
    }

    // ---------------------------------------------------------------- encrypted requests

    fn request(&mut self, req: Req) -> Value {
        let fail = |id: u32, code: &str| json!({ "id": id, "ok": false, "error": code });
        let host_of = |origin: &str| parse_origin(origin, cfg!(debug_assertions)).map(|o| o.host).ok();
        match req {
            Req::Status { id } => json!({ "id": id, "ok": true, "unlocked": self.unlocked() }),
            Req::OpenDesktop { id } => {
                super::show_window(&self.app);
                json!({ "id": id, "ok": true })
            }
            Req::Generate { id, length, symbols } => {
                let opts = GeneratorOptions {
                    length: length.unwrap_or(20).clamp(12, 64),
                    lowercase: true,
                    uppercase: true,
                    digits: true,
                    symbols: symbols.unwrap_or(true),
                    exclude_ambiguous: true,
                };
                json!({ "id": id, "ok": true, "password": generate_password(&opts).as_str() })
            }
            Req::SiteInfo { id, origin } => {
                let Some(host) = host_of(&origin) else { return fail(id, "BAD_REQUEST") };
                let g = self.shared.lock_inner();
                let Some(s) = g.session.as_ref() else { return fail(id, "LOCKED") };
                let Ok(list) = s.accounts_for_site(&host) else { return fail(id, "BAD_REQUEST") };
                // Privacy mode (D5): a count only, no names.
                let fillable = list.iter().filter(|a| a.kind.fillable()).count();
                json!({ "id": id, "ok": true, "count": fillable, "suggested": list.len() - fillable })
            }
            Req::ListAccounts { id, origin } => {
                let Some(host) = host_of(&origin) else { return fail(id, "BAD_REQUEST") };
                let list = {
                    let g = self.shared.lock_inner();
                    let Some(s) = g.session.as_ref() else { return fail(id, "LOCKED") };
                    match s.accounts_for_site(&host) {
                        Ok(l) => l,
                        Err(_) => return fail(id, "BAD_REQUEST"),
                    }
                };
                let now = Instant::now();
                self.handles.retain(|_, (_, _, t)| now.duration_since(*t) < HANDLE_TTL);
                let accounts: Vec<Value> = list
                    .into_iter()
                    .map(|a| {
                        let handle = a.kind.fillable().then(|| {
                            let h = hex::encode(duoverrou_core::crypto::random_array::<16>());
                            self.handles.insert(h.clone(), (a.entry_id.clone(), host.clone(), now));
                            h
                        });
                        json!({ "handle": handle, "title": a.title, "label": a.display_name, "username": a.username, "match": a.kind })
                    })
                    .collect();
                json!({ "id": id, "ok": true, "site": host, "accounts": accounts })
            }
            Req::Fill { id, origin, handle } => self.fill(id, &origin, &handle),
            Req::SuggestSubscription { id, origin, name, amount, currency, unit, count, trial_days } => {
                let Some(host) = host_of(&origin) else { return fail(id, "BAD_REQUEST") };
                if !self.unlocked() {
                    return fail(id, "LOCKED");
                }
                let unit = match unit.as_str() {
                    "week" | "month" | "year" => unit,
                    _ => return fail(id, "BAD_REQUEST"),
                };
                if name.chars().count() > 200 || amount.len() > 32 || currency.len() > 3 || !(1..=999).contains(&count) || trial_days.is_some_and(|d| d > 366) {
                    return fail(id, "BAD_REQUEST");
                }
                // Only a draft for the user to review; the amount is parsed exactly when saved.
                broker().suggest_subscription(&self.app, super::SubDraft { id: String::new(), site: host, name, amount, currency, unit, count, trial_days, at: 0 });
                json!({ "id": id, "ok": true })
            }
            Req::SuggestLogin { id, origin, mode, username, password } => {
                let Some(host) = host_of(&origin) else { return fail(id, "BAD_REQUEST") };
                if !self.unlocked() {
                    // Kept nowhere while locked (sealed inbox, D6, is a later step).
                    return fail(id, "LOCKED");
                }
                if password.is_empty() || password.len() > 1024 || username.len() > 256 {
                    return fail(id, "BAD_REQUEST");
                }
                broker().suggest(&self.app, mode, host, username, Zeroizing::new(password));
                json!({ "id": id, "ok": true })
            }
        }
    }

    fn fill(&mut self, id: u32, origin: &str, handle: &str) -> Value {
        let fail = |code: &str| json!({ "id": id, "ok": false, "error": code });
        let Ok(o) = parse_origin(origin, cfg!(debug_assertions)) else { return fail("BAD_REQUEST") };
        // One-time handle, for this exact site, still fresh.
        let Some((entry_id, host, issued)) = self.handles.remove(handle) else { return fail("DENIED") };
        if host != o.host || issued.elapsed() > HANDLE_TTL {
            return fail("DENIED");
        }
        // Re-check the account still belongs to this site and may be filled.
        let (title, label, critical) = {
            let g = self.shared.lock_inner();
            let Some(s) = g.session.as_ref() else { return fail("LOCKED") };
            let Ok(e) = s.get_entry(&entry_id) else { return fail("NO_MATCH") };
            if !match_account(&e.data.domain, &e.data.related_domains, &host).is_some_and(|k| k.fillable()) {
                return fail("NO_MATCH");
            }
            (e.data.title.clone(), e.data.display_name.clone(), e.data.classification == Classification::Critical)
        };
        // First fill per site per unlock (D4), and every time for critical accounts.
        if critical || !broker().site_approved(&host) {
            let view = super::PromptView {
                id: String::new(),
                kind: PromptKind::Fill,
                browser: self.browser.clone(),
                site: host.clone(),
                account: if label.is_empty() { title } else { format!("{title} ({label})") },
                code: String::new(),
            };
            if !broker().ask(&self.app, view, FILL_TIMEOUT) {
                return fail("DENIED");
            }
            if !critical {
                broker().approve_site(&host);
            }
        }
        let g = self.shared.lock_inner();
        let Some(s) = g.session.as_ref() else { return fail("LOCKED") };
        let Ok(e) = s.get_entry(&entry_id) else { return fail("NO_MATCH") };
        let username = if e.data.username.is_empty() { e.data.email.clone() } else { e.data.username.clone() };
        json!({ "id": id, "ok": true, "username": username, "password": e.data.password.as_str() })
    }
}
