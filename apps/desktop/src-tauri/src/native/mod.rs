//! Browser extension integration (Phase 4): native-messaging host mode,
//! the named-pipe server, approvals shown in the desktop app, and the
//! suggestions the browser sends (new or changed passwords).
//!
//! The desktop app is the only authority: the extension never sees the
//! vault, a record id, the vault key or a list of all accounts. Everything
//! that reveals or stores a secret needs an unlocked vault, and filling a
//! site for the first time after unlocking (always, for critical accounts)
//! needs a click in this app (decision D4).

pub mod conn;
pub mod host;
pub mod pipe;

use std::collections::HashSet;
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use duoverrou_core::domains::match_account;
use duoverrou_core::entry::EntryInput;
use duoverrou_core::native::PairingView;
use duoverrou_core::vault::now;

use crate::state::Shared;

/// Host name registered with the browsers.
pub const HOST_NAME: &str = "com.duoverrou.host";

/// Development build of the extension: unpacked with a fixed public key in
/// its manifest, so its id is stable. Accepted by debug builds only.
pub const DEV_EXTENSION_ID: &str = "ahmloknbgbcodifbmacgmbpildjcgffj";

/// Extension ids this build talks to. Store ids (decision D12) are set at
/// release build time (`DUOVERROU_EXTENSION_IDS=id1,id2`).
pub fn allowed_extension_ids() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = option_env!("DUOVERROU_EXTENSION_IDS")
        .map(|s| s.split(',').map(str::trim).filter(|s| s.len() == 32).collect())
        .unwrap_or_default();
    if cfg!(debug_assertions) {
        v.push(DEV_EXTENSION_ID);
    }
    v
}

// ------------------------------------------------------------------ prompts & suggestions

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptKind {
    Pair,
    Fill,
}

/// What the desktop shows when the browser asks for something.
#[derive(Debug, Clone, Serialize)]
pub struct PromptView {
    pub id: String,
    pub kind: PromptKind,
    pub browser: String,
    pub site: String,
    pub account: String,
    /// Pairing comparison code (pairing prompts only).
    pub code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestMode {
    New,
    Change,
}

struct Suggestion {
    id: String,
    mode: SuggestMode,
    host: String,
    username: String,
    password: Zeroizing<String>,
    at: u64,
}

/// A subscription seen on a page (decision D9: on demand), to review.
#[derive(Debug, Clone, Serialize)]
pub struct SubDraft {
    pub id: String,
    pub site: String,
    pub name: String,
    pub amount: String,
    pub currency: String,
    pub unit: String,
    pub count: u16,
    pub trial_days: Option<u16>,
    pub at: u64,
}

pub struct Broker {
    prompts: Mutex<Vec<(PromptView, mpsc::Sender<bool>)>>,
    approved: Mutex<HashSet<String>>,
    suggestions: Mutex<Vec<Suggestion>>,
    subs: Mutex<Vec<SubDraft>>,
}

const MAX_SUGGESTIONS: usize = 20;

pub fn broker() -> &'static Broker {
    static B: OnceLock<Broker> = OnceLock::new();
    B.get_or_init(|| Broker {
        prompts: Mutex::new(Vec::new()),
        approved: Mutex::new(HashSet::new()),
        suggestions: Mutex::new(Vec::new()),
        subs: Mutex::new(Vec::new()),
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

impl Broker {
    /// Ask the user in the desktop app; false on "deny", timeout or lock.
    /// Only one pairing prompt at a time (a flood of requests is refused).
    pub fn ask(&self, app: &AppHandle, mut view: PromptView, timeout: Duration) -> bool {
        let (tx, rx) = mpsc::channel();
        {
            let mut p = lock(&self.prompts);
            if p.len() >= 5 || (view.kind == PromptKind::Pair && p.iter().any(|(v, _)| v.kind == PromptKind::Pair)) {
                return false;
            }
            view.id = hex::encode(duoverrou_core::crypto::random_array::<8>());
            p.push((view.clone(), tx));
        }
        let _ = app.emit("browser-prompt", ());
        show_window(app);
        let answer = rx.recv_timeout(timeout).unwrap_or(false);
        lock(&self.prompts).retain(|(v, _)| v.id != view.id);
        let _ = app.emit("browser-prompt", ());
        answer
    }

    fn answer(&self, id: &str, allow: bool) {
        if let Some((_, tx)) = lock(&self.prompts).iter().find(|(v, _)| v.id == id) {
            let _ = tx.send(allow);
        }
    }

    pub fn site_approved(&self, host: &str) -> bool {
        lock(&self.approved).contains(host)
    }

    pub fn approve_site(&self, host: &str) {
        lock(&self.approved).insert(host.to_string());
    }

    pub fn suggest(&self, app: &AppHandle, mode: SuggestMode, host: String, username: String, password: Zeroizing<String>) {
        let mut s = lock(&self.suggestions);
        // The newest suggestion for the same site + username replaces older ones.
        s.retain(|x| !(x.host == host && x.username == username));
        if s.len() >= MAX_SUGGESTIONS {
            s.remove(0);
        }
        s.push(Suggestion { id: hex::encode(duoverrou_core::crypto::random_array::<8>()), mode, host, username, password, at: now() });
        drop(s);
        let _ = app.emit("browser-suggestion", ());
    }

    pub fn suggest_subscription(&self, app: &AppHandle, mut d: SubDraft) {
        d.id = hex::encode(duoverrou_core::crypto::random_array::<8>());
        d.at = now();
        let mut s = lock(&self.subs);
        s.retain(|x| !(x.site == d.site && x.name == d.name));
        if s.len() >= MAX_SUGGESTIONS {
            s.remove(0);
        }
        s.push(d);
        drop(s);
        let _ = app.emit("browser-suggestion", ());
    }
}

/// Called when the vault locks: per-site approvals, open prompts and
/// pending suggestions (which hold passwords) are dropped.
pub fn on_lock() {
    let b = broker();
    lock(&b.approved).clear();
    lock(&b.prompts).clear(); // dropping the senders answers "deny"
    lock(&b.suggestions).clear();
    lock(&b.subs).clear();
}

// ------------------------------------------------------------------ startup

static PIPE_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Start the pipe server for browser connections (background thread).
pub fn start(app: AppHandle, shared: Shared) {
    std::thread::spawn(move || {
        let res = pipe::serve(move |file| {
            let (app, shared) = (app.clone(), shared.clone());
            std::thread::spawn(move || conn::handle(file, shared, app));
        });
        if let Err(e) = res {
            *lock(&PIPE_ERROR) = Some(e);
        }
    });
}

// ------------------------------------------------------------------ registration with Chrome / Edge

const REG_KEYS: [&str; 2] = [r"HKCU\Software\Google\Chrome\NativeMessagingHosts", r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts"];

fn manifest_path(sh: &Shared) -> std::path::PathBuf {
    sh.data_dir.join("browser").join(format!("{HOST_NAME}.json"))
}

fn reg(args: &[&str]) -> bool {
    let mut cmd = std::process::Command::new("reg.exe");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd.output().map(|o| o.status.success()).unwrap_or(false)
}

fn registered(sh: &Shared) -> bool {
    manifest_path(sh).exists() && REG_KEYS.iter().any(|k| reg(&["query", &format!(r"{k}\{HOST_NAME}"), "/ve"]))
}

// ------------------------------------------------------------------ commands

type R<T> = Result<T, String>;

#[derive(Serialize)]
pub struct BrowserStatus {
    registered: bool,
    pipe_error: Option<String>,
    extension_ids: Vec<&'static str>,
    pairings: Vec<PairingView>,
    unlocked: bool,
}

#[tauri::command]
pub fn browser_status(state: State<'_, Shared>) -> BrowserStatus {
    let (pairings, unlocked) = {
        let g = state.lock_inner();
        match g.session.as_ref() {
            Some(s) => (s.browser_pairings().unwrap_or_default(), true),
            None => (Vec::new(), false),
        }
    };
    BrowserStatus { registered: registered(&state), pipe_error: lock(&PIPE_ERROR).clone(), extension_ids: allowed_extension_ids(), pairings, unlocked }
}

/// Register (or remove) DuoVerrou as the native-messaging host for Chrome
/// and Edge, for this Windows user only (HKCU). Done when the user asks.
#[tauri::command]
pub fn browser_register(state: State<'_, Shared>, enable: bool) -> R<bool> {
    let path = manifest_path(&state);
    if enable {
        let ids = allowed_extension_ids();
        if ids.is_empty() {
            return Err("This build has no browser extension id configured.".into());
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let manifest = serde_json::json!({
            "name": HOST_NAME,
            "description": "DuoVerrou desktop connection",
            "path": exe,
            "type": "stdio",
            "allowed_origins": ids.iter().map(|id| format!("chrome-extension://{id}/")).collect::<Vec<_>>(),
        });
        std::fs::create_dir_all(path.parent().expect("has parent")).map_err(|e| e.to_string())?;
        std::fs::write(&path, serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let target = path.to_string_lossy().to_string();
        // Register for every browser (no short-circuit), succeed if any worked.
        let mut ok = false;
        for k in REG_KEYS {
            ok |= reg(&["add", &format!(r"{k}\{HOST_NAME}"), "/ve", "/t", "REG_SZ", "/d", &target, "/f"]);
        }
        if !ok {
            return Err("Could not register with the browsers.".into());
        }
    } else {
        for k in REG_KEYS {
            reg(&["delete", &format!(r"{k}\{HOST_NAME}"), "/f"]);
        }
        let _ = std::fs::remove_file(&path);
    }
    Ok(registered(&state))
}

#[tauri::command]
pub fn browser_revoke(state: State<'_, Shared>, id: String) -> R<()> {
    let mut g = state.lock_inner();
    let s = g.session.as_mut().ok_or("LOCKED")?;
    s.revoke_pairing(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_prompts(state: State<'_, Shared>) -> Vec<PromptView> {
    if state.lock_inner().session.is_none() {
        return Vec::new();
    }
    lock(&broker().prompts).iter().map(|(v, _)| v.clone()).collect()
}

#[tauri::command]
pub fn browser_answer(state: State<'_, Shared>, id: String, allow: bool) -> R<()> {
    // A click in the app is only trusted while the vault is unlocked.
    if state.lock_inner().session.is_none() {
        return Err("LOCKED".into());
    }
    broker().answer(&id, allow);
    Ok(())
}

#[derive(Serialize)]
pub struct MatchView {
    id: String,
    title: String,
    label: String,
    username: String,
}

#[derive(Serialize)]
pub struct SuggestionView {
    id: String,
    mode: SuggestMode,
    site: String,
    username: String,
    at: u64,
    /// Saved accounts on this site (exact or approved related host).
    matches: Vec<MatchView>,
}

#[tauri::command]
pub fn browser_suggestions(state: State<'_, Shared>) -> R<Vec<SuggestionView>> {
    let g = state.lock_inner();
    let s = g.session.as_ref().ok_or("LOCKED")?;
    let entries = s.list_entries().map_err(|e| e.to_string())?;
    let list = lock(&broker().suggestions);
    Ok(list
        .iter()
        .rev()
        .map(|x| SuggestionView {
            id: x.id.clone(),
            mode: x.mode,
            site: x.host.clone(),
            username: x.username.clone(),
            at: x.at,
            matches: entries
                .iter()
                .filter(|e| s.get_entry(&e.id).is_ok_and(|full| match_account(&full.data.domain, &full.data.related_domains, &x.host).is_some_and(|k| k.fillable())))
                .map(|e| MatchView { id: e.id.clone(), title: e.title.clone(), label: e.display_name.clone(), username: if e.username.is_empty() { e.email.clone() } else { e.username.clone() } })
                .collect(),
        })
        .collect())
}

/// Save a suggestion the user approved: as a new account, or as the new
/// password of an existing account (its old password goes to history).
#[tauri::command]
pub fn browser_save_suggestion(state: State<'_, Shared>, id: String, entry_id: Option<String>, title: String) -> R<String> {
    let sug = {
        let mut list = lock(&broker().suggestions);
        let i = list.iter().position(|x| x.id == id).ok_or("This suggestion is no longer available.")?;
        list.remove(i)
    };
    let mut g = state.lock_inner();
    let s = g.session.as_mut().ok_or("LOCKED")?;
    let res = match entry_id.filter(|e| !e.is_empty()) {
        Some(eid) => {
            let e = s.get_entry(&eid).map_err(|e| e.to_string())?;
            let mut input = e.data.clone();
            input.password = sug.password.as_str().to_string();
            if input.username.is_empty() && !sug.username.is_empty() && !sug.username.contains('@') {
                input.username = sug.username.clone();
            }
            s.update_entry(&eid, input).map(|_| eid)
        }
        None => {
            let mut input = EntryInput::default();
            input.title = if title.trim().is_empty() { sug.host.clone() } else { title.trim().to_string() };
            input.domain = sug.host.clone();
            if sug.username.contains('@') {
                input.email = sug.username.clone();
            } else {
                input.username = sug.username.clone();
            }
            input.password = sug.password.as_str().to_string();
            s.add_entry(input)
        }
    };
    res.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn browser_dismiss_suggestion(id: String) {
    lock(&broker().suggestions).retain(|x| x.id != id);
    lock(&broker().subs).retain(|x| x.id != id);
}

#[tauri::command]
pub fn browser_subscription_drafts(state: State<'_, Shared>) -> R<Vec<SubDraft>> {
    if state.lock_inner().session.is_none() {
        return Err("LOCKED".into());
    }
    Ok(lock(&broker().subs).iter().rev().cloned().collect())
}
