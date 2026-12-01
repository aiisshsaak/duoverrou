//! Tauri commands. Every command validates its inputs independently of the
//! UI; drive roots must be among the drives the backend itself discovered.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use duoverrou_core::entry::{Classification, EntryInput, EntrySummary};
use duoverrou_core::generator::{self, GeneratorOptions};
use duoverrou_core::keyfile::KeyFile;
use duoverrou_core::usb::{self, KeyPresence, RemovableDrive};
use duoverrou_core::vault::{AuthMethod, DeviceView, SecurityReport, VaultInfo};
use duoverrou_core::{KdfPolicy, LockedVault, Role, Session, SlotStatus, UnlockOptions, VaultError};
use zeroize::Zeroizing;

use crate::state::{Settings, Shared};

type R<T> = Result<T, String>;

/// Integrity problems are passed to the UI as `INTEGRITY:{json}` so it can
/// explain them and ask for consent; every other error is plain text.
fn msg(e: VaultError) -> String {
    match &e {
        VaultError::Integrity(i) => format!("INTEGRITY:{}", serde_json::to_string(i).unwrap_or_default()),
        _ => e.to_string(),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

fn with_session<T>(sh: &Shared, f: impl FnOnce(&mut Session) -> Result<T, VaultError>) -> R<T> {
    let mut g = sh.lock_inner();
    g.last_activity = Instant::now();
    let s = g.session.as_mut().ok_or_else(|| "LOCKED".to_string())?;
    f(s).map_err(msg)
}

fn current_vault_id(sh: &Shared) -> Option<String> {
    LockedVault::open(&sh.vault_path()).ok().map(|v| hex_id(&v.vault_id()))
}

fn hex_id(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------------ drives

#[derive(Serialize)]
pub struct DriveView {
    root: String,
    label: String,
    simulated: bool,
    has_key: bool,
    has_backup: bool,
    backup_generation: Option<u64>,
    backup_modified_at: Option<u64>,
    other_vault_keys: usize,
    any_backup: bool,
    /// "active" | "revoked" | "invalid" | "none" — from the public header only.
    key_status: &'static str,
}

pub fn discovered_drives() -> Vec<(RemovableDrive, bool)> {
    let mut out: Vec<(RemovableDrive, bool)> = usb::list_removable_drives().into_iter().map(|d| (d, false)).collect();
    // Development builds only: treat sub-folders of DUOVERROU_DEV_SIMULATED_USB
    // as removable drives so the GUI can be exercised without hardware.
    // This code is compiled out of release builds.
    #[cfg(debug_assertions)]
    if let Ok(dir) = std::env::var("DUOVERROU_DEV_SIMULATED_USB") {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten().filter(|e| e.path().is_dir()) {
                let name = e.file_name().to_string_lossy().to_string();
                out.push((usb::describe_drive(e.path(), format!("SIMULATED {name}")), true));
            }
        }
    }
    out
}

fn resolve_drive(root: &str) -> R<PathBuf> {
    discovered_drives()
        .into_iter()
        .find(|(d, _)| d.root.to_string_lossy() == root)
        .map(|(d, _)| d.root)
        .ok_or_else(|| "That drive is no longer connected.".to_string())
}

#[tauri::command]
pub async fn list_drives(state: State<'_, Shared>) -> R<Vec<DriveView>> {
    let sh = state.inner().clone();
    blocking(move || {
        let locked = LockedVault::open(&sh.vault_path()).ok();
        let vid = locked.as_ref().map(|v| hex_id(&v.vault_id()));
        let key_status = |root: &std::path::Path| -> &'static str {
            let Some(lv) = locked.as_ref() else { return "none" };
            let path = KeyFile::path_for(root, &lv.vault_id());
            if !path.exists() {
                return "none";
            }
            match KeyFile::read(&path) {
                Ok(kf) => match lv.header().slot(&kf.slot_id) {
                    Some(s) if s.status == SlotStatus::Active => "active",
                    Some(_) => "revoked",
                    None => "invalid",
                },
                Err(_) => "invalid",
            }
        };
        Ok(discovered_drives()
            .into_iter()
            .map(|(d, simulated)| {
                let has_key = vid.as_ref().is_some_and(|v| d.key_files.contains(v));
                let has_backup = vid.as_ref().is_some_and(|v| d.has_backup.contains(v));
                let backup = vid.as_ref().filter(|_| has_backup).and_then(|v| {
                    duoverrou_core::inspect_backup(&d.root.join("DUOVERROU").join(format!("{v}.dvbackup"))).ok()
                });
                DriveView {
                    root: d.root.to_string_lossy().to_string(),
                    label: if d.label.is_empty() { "USB drive".into() } else { d.label.clone() },
                    simulated,
                    has_key,
                    has_backup,
                    backup_generation: backup.as_ref().map(|b| b.generation),
                    backup_modified_at: backup.as_ref().map(|b| b.modified_at),
                    any_backup: !d.has_backup.is_empty(),
                    key_status: key_status(&d.root),
                    other_vault_keys: d.key_files.iter().filter(|k| Some(*k) != vid.as_ref()).count(),
                }
            })
            .collect())
    })
    .await
}

// ------------------------------------------------------------------ status / lock

#[derive(Serialize)]
pub struct AppStatus {
    vault_exists: bool,
    /// Number of vaults on this PC and the selected one's display name.
    vault_count: usize,
    vault_name: String,
    unlocked: bool,
    vault_id: Option<String>,
    dev_simulated_usb: bool,
}

#[tauri::command]
pub fn app_status(state: State<'_, Shared>) -> AppStatus {
    let sh = state.inner();
    let current = sh.vault_path();
    let vaults = crate::vaults::list(&sh.data_dir, &current);
    AppStatus {
        vault_exists: current.exists(),
        vault_count: vaults.len(),
        vault_name: vaults.iter().find(|v| v.current).map(|v| v.name.clone()).unwrap_or_default(),
        unlocked: sh.lock_inner().session.is_some(),
        vault_id: current_vault_id(sh),
        dev_simulated_usb: cfg!(debug_assertions) && std::env::var("DUOVERROU_DEV_SIMULATED_USB").is_ok(),
    }
}

fn install_session(sh: &Shared, app: &AppHandle, session: Session) -> R<()> {
    let stop = Arc::new(AtomicBool::new(false));
    if let AuthMethod::Usb { key_path, .. } = session.auth() {
        let presence = KeyPresence::capture(key_path).map_err(msg)?;
        let (sh2, app2) = (sh.clone(), app.clone());
        usb::spawn_removal_watcher(presence, usb::DEFAULT_POLL, stop.clone(), move || {
            sh2.lock_now(Some(&app2), "usb_removed");
        });
    }
    let mut g = sh.lock_inner();
    if let Some(old) = g.watcher_stop.replace(stop) {
        old.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    g.session = Some(session);
    g.breaches = None;
    g.last_activity = Instant::now();
    g.last_reauth = Some(Instant::now());
    let check = g.settings.breach_check;
    drop(g);
    if check {
        // Opt-in leak check in the background; the UI refreshes on the event.
        let (sh2, app2) = (sh.clone(), app.clone());
        std::thread::spawn(move || {
            if let Ok(st) = crate::breach::check_all(&sh2) {
                let _ = app2.emit("breaches-checked", st.breached.len());
            }
        });
    }
    Ok(())
}

#[tauri::command]
pub fn lock(app: AppHandle, state: State<'_, Shared>) {
    state.lock_now(Some(&app), "manual");
}

#[tauri::command]
pub fn touch(state: State<'_, Shared>) {
    state.lock_inner().last_activity = Instant::now();
}

// ------------------------------------------------------------------ create / unlock

#[derive(Serialize)]
pub struct Created {
    recovery_code: String,
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, state: State<'_, Shared>, passphrase: String, drive_root: String, label: String, name: Option<String>) -> R<Created> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || {
        if sh.lock_inner().session.is_some() {
            return Err("Lock the open vault first.".into());
        }
        let root = resolve_drive(&drive_root)?;
        // Always a new file: an existing vault is never replaced.
        let (file, path) = crate::vaults::new_path(&sh.data_dir);
        let (session, code) = duoverrou_core::create_vault(duoverrou_core::CreateOptions {
            path: &path,
            passphrase: &passphrase,
            master_usb_root: &root,
            master_label: if label.trim().is_empty() { "USB 01 — Master" } else { label.trim() },
            kdf: KdfPolicy::production(),
        })
        .map_err(msg)?;
        sh.set_vault_path(path);
        let _ = crate::vaults::set_name(&sh.data_dir, &file, name.as_deref().unwrap_or_default());
        let _ = crate::vaults::set_last(&sh.data_dir, &file);
        install_session(&sh, &app, session)?;
        Ok(Created { recovery_code: code.display().to_string() })
    })
    .await
}

#[tauri::command]
pub async fn unlock_usb(app: AppHandle, state: State<'_, Shared>, drive_root: String, passphrase: String, accept_integrity: Option<bool>) -> R<()> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || {
        let root = resolve_drive(&drive_root)?;
        let lv = LockedVault::open(&sh.vault_path()).map_err(msg)?;
        let key = KeyFile::path_for(&root, &lv.vault_id());
        let opts = UnlockOptions { accept_integrity_issue: accept_integrity.unwrap_or(false) };
        let session = lv.unlock_with_usb_opts(&key, &passphrase, opts).map_err(msg)?;
        install_session(&sh, &app, session)
    })
    .await
}

#[tauri::command]
pub async fn unlock_recovery(app: AppHandle, state: State<'_, Shared>, code: String, accept_integrity: Option<bool>) -> R<()> {
    let sh = state.inner().clone();
    let code = Zeroizing::new(code);
    blocking(move || {
        let lv = LockedVault::open(&sh.vault_path()).map_err(msg)?;
        let opts = UnlockOptions { accept_integrity_issue: accept_integrity.unwrap_or(false) };
        let session = lv.unlock_with_recovery_code_opts(&code, opts).map_err(msg)?;
        install_session(&sh, &app, session)
    })
    .await
}

// ------------------------------------------------------------------ vault & devices

#[tauri::command]
pub fn vault_info(state: State<'_, Shared>) -> R<VaultInfo> {
    with_session(&state, |s| s.info())
}

#[tauri::command]
pub fn devices(state: State<'_, Shared>) -> R<Vec<DeviceView>> {
    with_session(&state, |s| Ok(s.devices()))
}

fn parse_role(r: &str) -> R<Role> {
    match r {
        "master" => Ok(Role::Master),
        "backup" => Ok(Role::Backup),
        "recovery_usb" => Ok(Role::RecoveryUsb),
        _ => Err("Unknown device role.".into()),
    }
}

#[tauri::command]
pub async fn enroll_usb(state: State<'_, Shared>, passphrase: String, drive_root: String, role: String, label: String) -> R<DeviceView> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || {
        let root = resolve_drive(&drive_root)?;
        let role = parse_role(&role)?;
        let label = if label.trim().is_empty() { "USB key".to_string() } else { label.trim().to_string() };
        with_session(&sh, |s| s.enroll_usb(&passphrase, &root, role, &label))
    })
    .await
}

#[tauri::command]
pub async fn revoke_device(state: State<'_, Shared>, passphrase: String, slot_id: String) -> R<()> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || with_session(&sh, |s| s.revoke(&passphrase, &slot_id))).await
}

// ------------------------------------------------------------------ entries

#[derive(Deserialize)]
pub struct EntryForm {
    title: String,
    domain: String,
    username: String,
    /// `None` on update = keep existing value.
    password: Option<String>,
    email: String,
    notes: String,
    recovery_codes: Option<Vec<String>>,
    totp_info: Option<String>,
    category: String,
    classification: Classification,
    expires_after_days: Option<u32>,
    // Format v2 fields. `None` = keep the stored value (older UI versions
    // do not send them). For `subscription_id`, an empty string clears it.
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    favourite: Option<bool>,
    #[serde(default)]
    subscription_id: Option<String>,
}

impl Drop for EntryForm {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.recovery_codes.zeroize();
        self.totp_info.zeroize();
    }
}

/// Reduce user input to an exact host name: strips scheme, credentials,
/// port, path and a trailing dot. No fuzzy matching.
pub fn normalize_domain(input: &str) -> String {
    let s = input.trim().to_lowercase();
    let s = s.split("://").last().unwrap_or("");
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit('@').next().unwrap_or("");
    let s = s.split(':').next().unwrap_or("");
    s.trim_end_matches('.').to_string()
}

fn apply_form(form: &EntryForm, base: Option<&EntryInput>) -> R<EntryInput> {
    if form.title.trim().is_empty() {
        return Err("A name is required.".into());
    }
    // Start from the stored entry so fields this form does not show (format
    // v2: url, display name, tags, favourite, subscription link, related
    // domains) are kept on edit instead of being silently dropped.
    let mut e = base.cloned().unwrap_or_default();
    e.title = form.title.trim().to_string();
    e.domain = normalize_domain(&form.domain);
    e.username = form.username.trim().to_string();
    e.email = form.email.trim().to_string();
    e.notes = form.notes.clone();
    e.category = form.category.trim().to_string();
    e.classification = form.classification;
    e.expires_after_days = form.expires_after_days.filter(|d| *d > 0);
    e.password = match (&form.password, base) {
        (Some(p), _) => p.clone(),
        (None, Some(b)) => b.password.clone(),
        (None, None) => String::new(),
    };
    e.recovery_codes = match (&form.recovery_codes, base) {
        (Some(c), _) => c.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        (None, Some(b)) => b.recovery_codes.clone(),
        (None, None) => Vec::new(),
    };
    e.totp_info = match (&form.totp_info, base) {
        (Some(t), _) => t.clone(),
        (None, Some(b)) => b.totp_info.clone(),
        (None, None) => String::new(),
    };
    if let Some(u) = &form.url {
        e.url = u.trim().to_string();
    }
    if let Some(d) = &form.display_name {
        e.display_name = d.trim().to_string();
    }
    if let Some(t) = &form.tags {
        e.tags = t.clone();
    }
    if let Some(f) = form.favourite {
        e.favourite = f;
    }
    if let Some(s) = &form.subscription_id {
        e.subscription_id = Some(s.trim().to_string()).filter(|s| !s.is_empty());
    }
    Ok(e)
}

#[tauri::command]
pub fn list_entries(state: State<'_, Shared>) -> R<Vec<EntrySummary>> {
    with_session(&state, |s| s.list_entries())
}

#[derive(Serialize)]
pub struct EntryDetail {
    id: String,
    title: String,
    domain: String,
    username: String,
    email: String,
    notes: String,
    category: String,
    classification: Classification,
    expires_after_days: Option<u32>,
    created_at: u64,
    modified_at: u64,
    password_changed_at: u64,
    has_password: bool,
    strength_bits: u32,
    recovery_codes_count: usize,
    has_totp: bool,
    history: Vec<u64>,
    url: String,
    display_name: String,
    tags: Vec<String>,
    favourite: bool,
    subscription_id: Option<String>,
    related_domains: Vec<String>,
}

#[tauri::command]
pub fn entry_detail(state: State<'_, Shared>, id: String) -> R<EntryDetail> {
    with_session(&state, |s| {
        let e = s.get_entry(&id)?;
        Ok(EntryDetail {
            id: e.id.clone(),
            title: e.data.title.clone(),
            domain: e.data.domain.clone(),
            username: e.data.username.clone(),
            email: e.data.email.clone(),
            notes: e.data.notes.clone(),
            category: e.data.category.clone(),
            classification: e.data.classification,
            expires_after_days: e.data.expires_after_days,
            created_at: e.created_at,
            modified_at: e.modified_at,
            password_changed_at: e.password_changed_at,
            has_password: !e.data.password.is_empty(),
            strength_bits: generator::estimate_bits(&e.data.password),
            recovery_codes_count: e.data.recovery_codes.len(),
            has_totp: !e.data.totp_info.is_empty(),
            history: e.password_history.iter().map(|h| h.replaced_at).collect(),
            url: e.data.url.clone(),
            display_name: e.data.display_name.clone(),
            tags: e.data.tags.clone(),
            favourite: e.data.favourite,
            subscription_id: e.data.subscription_id.clone(),
            related_domains: e.data.related_domains.iter().map(|r| r.domain.clone()).collect(),
        })
    })
}

/// Reveal a secret field. Requires a recent re-authentication (passphrase)
/// within `reauth_minutes`; unlocking counts as authentication.
#[tauri::command]
pub async fn reveal_secret(state: State<'_, Shared>, id: String, field: String, passphrase: Option<String>) -> R<Vec<String>> {
    let sh = state.inner().clone();
    let passphrase = passphrase.map(Zeroizing::new);
    blocking(move || {
        let mut g = sh.lock_inner();
        g.last_activity = Instant::now();
        let window = Duration::from_secs(u64::from(g.settings.reauth_minutes) * 60);
        let fresh = g.last_reauth.is_some_and(|t| t.elapsed() < window);
        let s = g.session.as_ref().ok_or("LOCKED")?;
        if !fresh {
            let p = passphrase.as_ref().ok_or("REAUTH_REQUIRED")?;
            s.verify_passphrase(p).map_err(msg)?;
        }
        let e = s.get_entry(&id).map_err(msg)?;
        let out = match field.as_str() {
            "password" => vec![e.data.password.clone()],
            "recovery_codes" => e.data.recovery_codes.clone(),
            "totp" => vec![e.data.totp_info.clone()],
            "history" => e.password_history.iter().map(|h| h.password.clone()).collect(),
            _ => return Err("Unknown field.".into()),
        };
        if !fresh {
            g.last_reauth = Some(Instant::now());
        }
        Ok(out)
    })
    .await
}

#[tauri::command]
pub fn add_entry(state: State<'_, Shared>, form: EntryForm) -> R<String> {
    let input = apply_form(&form, None)?;
    with_session(&state, |s| s.add_entry(input))
}

#[tauri::command]
pub fn update_entry(state: State<'_, Shared>, id: String, form: EntryForm) -> R<()> {
    with_session(&state, |s| {
        let base = s.get_entry(&id)?;
        let input = apply_form(&form, Some(&base.data)).map_err(|_| VaultError::PolicyViolation("A name is required."))?;
        s.update_entry(&id, input)
    })
}

#[tauri::command]
pub fn delete_entry(state: State<'_, Shared>, id: String) -> R<()> {
    with_session(&state, |s| s.delete_entry(&id))
}

#[tauri::command]
pub fn generate_password(options: GeneratorOptions) -> String {
    generator::generate_password(&options).to_string()
}

#[tauri::command]
pub fn password_strength(password: String) -> u32 {
    let p = Zeroizing::new(password);
    generator::estimate_bits(&p)
}

// ------------------------------------------------------------------ security

#[derive(Serialize)]
pub struct Warning {
    level: &'static str,
    title: String,
    detail: String,
    page: &'static str,
}

#[derive(Serialize)]
pub struct SecurityOverview {
    report: SecurityReport,
    score: u32,
    active_usb: usize,
    has_backup_usb: bool,
    has_recovery_usb: bool,
    has_recovery_code: bool,
    recovery_code_age_days: u64,
    unlocked_with_recovery: bool,
    warnings: Vec<Warning>,
}

#[tauri::command]
pub fn security_report(state: State<'_, Shared>) -> R<SecurityOverview> {
    let (settings, breaches) = {
        let g = state.lock_inner();
        (g.settings.clone(), g.breaches.clone())
    };
    with_session(&state, |s| {
        let report = s.security_report()?;
        let info = s.info()?;
        let devs = s.devices();
        let active = |r: Role| devs.iter().any(|d| d.role == r && d.status == SlotStatus::Active);
        let active_usb = devs.iter().filter(|d| d.status == SlotStatus::Active && d.role.is_usb()).count();
        let now = duoverrou_core::vault::now();
        let rec_age = now.saturating_sub(info.recovery_code_created_at) / 86_400;
        let mut w = Vec::new();
        let (targets, _) = crate::backup_sync::run(s, &settings, false);
        if let Some(g) = crate::backup_sync::newest_elsewhere(&targets, s.generation()) {
            w.push(Warning {
                level: "critical",
                title: "A newer copy of your vault exists".into(),
                detail: format!("A backup or USB key has seen version {g}, but this PC has version {}. This PC's vault may have been replaced with an older copy. Backups holding the newer version are not overwritten. Choose what to keep in Backup & recovery.", s.generation()),
                page: "backups",
            });
        }
        if info.unlocked_with == "recovery_code" {
            w.push(Warning { level: "critical", title: "Unlocked with the recovery code".into(), detail: "Set a new master passphrase, then replace your recovery code.".into(), page: "backups" });
        }
        if !active(Role::Backup) {
            w.push(Warning { level: "high", title: "No backup USB key".into(), detail: "If you lose your master USB you will need the recovery code. Enrol a second USB key.".into(), page: "usb" });
        }
        if !active(Role::RecoveryUsb) {
            w.push(Warning { level: "medium", title: "No recovery USB with encrypted backup".into(), detail: "A recovery USB lets you restore everything on a new computer.".into(), page: "usb" });
        }
        if !active(Role::RecoveryCode) {
            w.push(Warning { level: "high", title: "No recovery code".into(), detail: "Generate a new paper recovery code.".into(), page: "backups" });
        }
        if report.weak > 0 {
            w.push(Warning { level: "high", title: format!("{} weak password(s)", report.weak), detail: "Replace them with generated passwords.".into(), page: "vault" });
        }
        let breached = match &breaches {
            Some(r) => crate::breach::breached_now(r, &crate::breach::current_hashes(s)?).len(),
            None => 0,
        };
        if breached > 0 {
            w.push(Warning { level: "critical", title: format!("{breached} password(s) found in data breaches"), detail: "These passwords are known to attackers. Change them now, starting with your most important accounts.".into(), page: "vault" });
        }
        if report.reused > 0 {
            w.push(Warning { level: "high", title: format!("{} account(s) share a password", report.reused), detail: "One breach would expose all of them.".into(), page: "vault" });
        }
        if report.expired > 0 {
            w.push(Warning { level: "medium", title: format!("{} password(s) past their renewal date", report.expired), detail: "Rotate them.".into(), page: "vault" });
        }
        if report.without_totp_critical > 0 {
            w.push(Warning { level: "medium", title: format!("{} critical account(s) without 2FA info", report.without_totp_critical), detail: "Enable two-factor authentication on these sites.".into(), page: "vault" });
        }
        let penalty: u32 = w.iter().map(|x| match x.level { "critical" => 30, "high" => 15, _ => 7 }).sum();
        Ok(SecurityOverview {
            score: 100u32.saturating_sub(penalty),
            active_usb,
            has_backup_usb: active(Role::Backup),
            has_recovery_usb: active(Role::RecoveryUsb),
            has_recovery_code: active(Role::RecoveryCode),
            recovery_code_age_days: rec_age,
            unlocked_with_recovery: info.unlocked_with == "recovery_code",
            report,
            warnings: w,
        })
    })
}

#[tauri::command]
pub async fn change_passphrase(state: State<'_, Shared>, current: Option<String>, new: String) -> R<()> {
    let sh = state.inner().clone();
    let current = current.map(Zeroizing::new);
    let new = Zeroizing::new(new);
    blocking(move || with_session(&sh, |s| s.change_passphrase(current.as_ref().map(|c| c.as_str()), &new, &KdfPolicy::production()))).await
}

#[tauri::command]
pub async fn rotate_recovery_code(state: State<'_, Shared>, passphrase: String) -> R<String> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || with_session(&sh, |s| s.rotate_recovery_code(&passphrase).map(|c| c.display().to_string()))).await
}

#[tauri::command]
pub async fn write_backup(state: State<'_, Shared>, drive_root: String) -> R<String> {
    let sh = state.inner().clone();
    blocking(move || {
        let root = resolve_drive(&drive_root)?;
        with_session(&sh, |s| s.write_backup(&root).map(|p| p.to_string_lossy().to_string()))
    })
    .await
}

/// Restore the encrypted backup from a recovery USB onto this computer, as an
/// additional vault (existing vaults are never replaced).
#[tauri::command]
pub async fn restore_backup(state: State<'_, Shared>, drive_root: String) -> R<()> {
    let sh = state.inner().clone();
    blocking(move || {
        let root = resolve_drive(&drive_root)?;
        let dir = root.join("DUOVERROU");
        let backup = std::fs::read_dir(&dir)
            .map_err(|_| "No DuoVerrou backup on this drive.".to_string())?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "dvbackup"))
            .ok_or("No DuoVerrou backup on this drive.")?;
        restore_as_new_vault(&sh, &backup)
    })
    .await
}

// ------------------------------------------------------------------ settings

/// Security settings (lock timings, backup destinations, network features)
/// may only be changed from an unlocked vault: someone at a locked DuoVerrou
/// must not be able to weaken the next session or redirect backups.
fn require_unlocked(sh: &Shared) -> R<()> {
    if sh.lock_inner().session.is_none() {
        return Err("LOCKED".into());
    }
    Ok(())
}

#[tauri::command]
pub fn get_settings(state: State<'_, Shared>) -> Settings {
    state.lock_inner().settings.clone()
}

#[tauri::command]
pub fn set_settings(state: State<'_, Shared>, settings: Settings) -> R<Settings> {
    require_unlocked(&state)?;
    let mut s = settings;
    s.inactivity_minutes = s.inactivity_minutes.min(240);
    s.reveal_seconds = s.reveal_seconds.clamp(5, 60);
    s.reauth_minutes = s.reauth_minutes.clamp(1, 60);
    // Folders are only changed through add/remove_backup_folder (validated),
    // and device sync only through sync_enable (which starts/stops Syncthing).
    {
        let g = state.lock_inner();
        s.backup_folders = g.settings.backup_folders.clone();
        s.p2p_sync = g.settings.p2p_sync;
    }
    state.save_settings(&s).map_err(|e| e.to_string())?;
    state.lock_inner().settings = s.clone();
    Ok(s)
}

// ------------------------------------------------------------------ leaked-password check

#[tauri::command]
pub fn breach_status(state: State<'_, Shared>) -> R<crate::breach::BreachStatus> {
    crate::breach::status(&state)
}

#[tauri::command]
pub async fn check_breaches(state: State<'_, Shared>) -> R<crate::breach::BreachStatus> {
    let sh = state.inner().clone();
    blocking(move || crate::breach::check_all(&sh)).await
}

/// Check one password typed in the editor (only when the user turned it on).
#[tauri::command]
pub async fn check_password_breach(state: State<'_, Shared>, password: String) -> R<u64> {
    let password = Zeroizing::new(password);
    {
        let g = state.lock_inner();
        if !g.settings.breach_check {
            return Err("The leak check is turned off.".into());
        }
        if g.session.is_none() {
            return Err("The vault is locked.".into());
        }
    }
    blocking(move || crate::breach::count_for(&password)).await
}

// ------------------------------------------------------------------ synthetic data & email

/// Adds clearly synthetic demo entries (fake credentials, example addresses).
/// Development builds only: the shipped app never creates fake accounts.
#[tauri::command]
pub fn load_sample_entries(state: State<'_, Shared>) -> R<usize> {
    if !cfg!(debug_assertions) {
        return Err("Demo data is not available in this version.".into());
    }
    let gen = |n: usize| generator::generate_password(&GeneratorOptions { length: n, ..Default::default() }).to_string();
    let shared = "Synthetic-Reused-42!".to_string();
    let rows: Vec<(&str, &str, &str, &str, String, &str, Classification, bool)> = vec![
        ("GitHub", "github.com", "alex-martin-demo", "alex.martin@example.com", gen(24), "Development", Classification::High, true),
        ("Proton Mail", "account.proton.me", "alex.martin", "alex.martin@example.com", gen(28), "Email", Classification::Critical, true),
        ("Outlook (work)", "login.live.com", "a.martin@contoso.example", "a.martin@contoso.example", gen(24), "Email", Classification::Critical, false),
        ("Banque Exemple", "secure.banque-exemple.fr", "12345678", "alex.martin@example.com", gen(20), "Finance", Classification::Critical, true),
        ("Amazon", "www.amazon.fr", "alex.martin@example.com", "alex.martin@example.com", shared.clone(), "Shopping", Classification::Normal, false),
        ("eBay", "signin.ebay.fr", "alexm_demo", "shopping.alias@example.net", shared.clone(), "Shopping", Classification::Normal, false),
        ("Netflix", "www.netflix.com", "alex.martin@example.com", "alex.martin@example.com", "Summer2024".into(), "Entertainment", Classification::Low, false),
        ("Spotify", "accounts.spotify.com", "alexmartin.music", "shopping.alias@example.net", gen(20), "Entertainment", Classification::Low, false),
        ("LinkedIn", "www.linkedin.com", "alex.martin@example.com", "alex.martin@example.com", gen(22), "Social", Classification::Normal, false),
        ("Impots.gouv (demo)", "cfspart.impots.gouv.fr", "0000000000000", "old.address@example.org", gen(20), "Administration", Classification::Critical, false),
        ("Notion", "www.notion.so", "alex.martin@example.com", "alex.martin@example.com", gen(24), "Productivity", Classification::Normal, true),
        ("Old forum", "forum.example.org", "alex1999", "old.address@example.org", "password123".into(), "Other", Classification::Low, false),
    ];
    with_session(&state, |s| {
        if !s.list_entries()?.is_empty() {
            return Err(VaultError::PolicyViolation("sample data can only be loaded into an empty vault"));
        }
        for (title, domain, user, email, pw, cat, class, totp) in &rows {
            let mut e = EntryInput::default();
            e.title = (*title).into();
            e.domain = (*domain).into();
            e.username = (*user).into();
            e.email = (*email).into();
            e.password = pw.clone();
            e.category = (*cat).into();
            e.classification = *class;
            e.notes = "Synthetic demo entry — not a real account.".into();
            if *totp {
                e.totp_info = "Authenticator app (demo)".into();
            }
            if *class == Classification::Critical {
                e.recovery_codes = vec!["DEMO-1111-2222".into(), "DEMO-3333-4444".into()];
                e.expires_after_days = Some(365);
            }
            s.add_entry(e)?;
        }
        Ok(rows.len())
    })
}

#[derive(Serialize)]
pub struct EmailAddressView {
    email: String,
    provider: String,
    accounts: Vec<(String, String)>,
}

/// Live aggregation of the registration e-mail addresses stored in the vault.
#[tauri::command]
pub fn email_overview(state: State<'_, Shared>) -> R<Vec<EmailAddressView>> {
    with_session(&state, |s| {
        let mut map: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for e in s.list_entries()? {
            if !e.email.is_empty() {
                map.entry(e.email.to_lowercase()).or_default().push((e.title.clone(), e.domain.clone()));
            }
        }
        Ok(map
            .into_iter()
            .map(|(email, accounts)| {
                let domain = email.split('@').nth(1).unwrap_or("").to_string();
                let provider = match domain.as_str() {
                    "gmail.com" | "googlemail.com" => "Gmail",
                    "outlook.com" | "hotmail.com" | "live.com" => "Outlook",
                    "proton.me" | "protonmail.com" => "Proton",
                    _ => "Other / custom domain",
                }
                .to_string();
                EmailAddressView { email, provider, accounts }
            })
            .collect())
    })
}

#[cfg(test)]
mod tests {
    use super::normalize_domain;

    #[test]
    fn domain_normalisation_is_exact() {
        assert_eq!(normalize_domain("https://User@Accounts.Example.com:443/login?x=1"), "accounts.example.com");
        assert_eq!(normalize_domain("example.com."), "example.com");
        assert_eq!(normalize_domain("  EXAMPLE.org/path "), "example.org");
        assert_eq!(normalize_domain(""), "");
    }

    #[test]
    fn editing_a_login_keeps_fields_the_form_does_not_show() {
        use super::{apply_form, EntryForm};
        use duoverrou_core::entry::{Classification, EntryInput, RelatedDomain};
        let mut base = EntryInput::default();
        base.title = "Synthetic".into();
        base.password = "synthetic-pw".into();
        base.url = "https://login.example.test/".into();
        base.display_name = "Work".into();
        base.tags = vec!["synthetic".into()];
        base.favourite = true;
        base.subscription_id = Some("ab".repeat(16));
        base.related_domains = vec![RelatedDomain { domain: "id.example.test".into(), approved_at: 7 }];
        let form = EntryForm {
            title: "Renamed".into(),
            domain: "example.test".into(),
            username: String::new(),
            password: None,
            email: String::new(),
            notes: String::new(),
            recovery_codes: None,
            totp_info: None,
            category: String::new(),
            classification: Classification::Normal,
            expires_after_days: None,
            url: None,
            display_name: None,
            tags: None,
            favourite: None,
            subscription_id: None,
        };
        let e = apply_form(&form, Some(&base)).unwrap();
        assert_eq!(e.title, "Renamed");
        assert_eq!(e.password, "synthetic-pw");
        assert_eq!(e.url, base.url);
        assert_eq!(e.display_name, "Work");
        assert_eq!(e.tags, base.tags);
        assert!(e.favourite);
        assert_eq!(e.subscription_id, base.subscription_id);
        assert_eq!(e.related_domains, base.related_domains);
    }
}

// ------------------------------------------------------------------ automatic & cloud backups

#[derive(Serialize)]
pub struct BackupStatus {
    settings: Settings,
    targets: Vec<crate::backup_sync::Target>,
    live_generation: u64,
    /// Set when a backup or key has seen a newer version than this PC's vault.
    newest_elsewhere: Option<u64>,
}

#[tauri::command]
pub async fn backup_status(state: State<'_, Shared>) -> R<BackupStatus> {
    let sh = state.inner().clone();
    blocking(move || {
        let g = sh.lock_inner();
        let s = g.session.as_ref().ok_or("LOCKED")?;
        let (targets, _) = crate::backup_sync::run(s, &g.settings, false);
        let newest_elsewhere = crate::backup_sync::newest_elsewhere(&targets, s.generation());
        Ok(BackupStatus { settings: g.settings.clone(), targets, live_generation: s.generation(), newest_elsewhere })
    })
    .await
}

#[tauri::command]
pub async fn sync_backups_now(state: State<'_, Shared>) -> R<usize> {
    let sh = state.inner().clone();
    blocking(move || {
        let mut g = sh.lock_inner();
        g.last_activity = Instant::now();
        let s = g.session.as_ref().ok_or("LOCKED")?;
        Ok(crate::backup_sync::run(s, &g.settings, true).1)
    })
    .await
}

#[tauri::command]
pub fn syncthing_installed() -> bool {
    crate::p2p::exe_path().is_some() || crate::backup_sync::syncthing_installed()
}

#[tauri::command]
pub fn suggest_cloud_folders() -> Vec<crate::backup_sync::CloudSuggestion> {
    crate::backup_sync::suggest_cloud_folders()
}

#[tauri::command]
pub async fn add_backup_folder(state: State<'_, Shared>, path: String) -> R<Settings> {
    let sh = state.inner().clone();
    blocking(move || {
        require_unlocked(&sh)?;
        let dir = PathBuf::from(path.trim());
        if !dir.is_absolute() || !dir.is_dir() {
            return Err("That folder doesn't exist.".into());
        }
        if dir.starts_with(&sh.data_dir) {
            return Err("Choose a folder outside DuoVerrou's own data folder.".into());
        }
        let dir = dir.to_string_lossy().to_string();
        let mut g = sh.lock_inner();
        let mut s = g.settings.clone();
        if s.backup_folders.iter().any(|f| f.eq_ignore_ascii_case(&dir)) {
            return Err("This folder is already in the list.".into());
        }
        if s.backup_folders.len() >= crate::backup_sync::MAX_FOLDERS {
            return Err("You can use up to 5 backup folders.".into());
        }
        s.backup_folders.push(dir);
        s.cloud_backup = true;
        sh.save_settings(&s).map_err(|e| e.to_string())?;
        g.settings = s.clone();
        if let Some(session) = g.session.as_ref() {
            crate::backup_sync::run(session, &s, true);
        }
        Ok(s)
    })
    .await
}

#[tauri::command]
pub fn remove_backup_folder(state: State<'_, Shared>, path: String) -> R<Settings> {
    let mut g = state.lock_inner();
    if g.session.is_none() {
        return Err("LOCKED".into());
    }
    let mut s = g.settings.clone();
    s.backup_folders.retain(|f| f != &path);
    state.save_settings(&s).map_err(|e| e.to_string())?;
    g.settings = s.clone();
    Ok(s)
}

// ------------------------------------------------------------------ device sync (bundled Syncthing)

/// Pairing changes who receives your backups, so once a vault exists they
/// need it unlocked. Before a vault exists (restoring on a new PC) they are
/// allowed, since there is nothing on this PC to protect yet.
fn may_change_sync(sh: &Shared) -> R<()> {
    if sh.any_vault() && sh.lock_inner().session.is_none() {
        return Err("Unlock your vault first.".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn sync_status(state: State<'_, Shared>) -> R<crate::p2p::SyncView> {
    let sh = state.inner().clone();
    blocking(move || {
        let enabled = sh.lock_inner().settings.p2p_sync;
        Ok(crate::p2p::view(&sh.data_dir, enabled))
    })
    .await
}

#[tauri::command]
pub async fn sync_enable(state: State<'_, Shared>, on: bool) -> R<crate::p2p::SyncView> {
    let sh = state.inner().clone();
    blocking(move || {
        may_change_sync(&sh)?;
        let folder = crate::p2p::folder_path(&sh.data_dir).to_string_lossy().to_string();
        if on {
            crate::p2p::start(&sh.data_dir)?;
            crate::p2p::set_autostart(&sh.data_dir, true)?;
        } else {
            crate::p2p::stop(&sh.data_dir);
            crate::p2p::set_autostart(&sh.data_dir, false)?;
        }
        let mut g = sh.lock_inner();
        let mut s = g.settings.clone();
        s.p2p_sync = on;
        if on {
            if !s.backup_folders.iter().any(|f| f.eq_ignore_ascii_case(&folder)) {
                if s.backup_folders.len() >= crate::backup_sync::MAX_FOLDERS {
                    return Err("You already use 5 backup folders. Remove one first.".into());
                }
                s.backup_folders.push(folder);
            }
            s.cloud_backup = true;
        } else {
            s.backup_folders.retain(|f| !f.eq_ignore_ascii_case(&folder));
        }
        sh.save_settings(&s).map_err(|e| e.to_string())?;
        g.settings = s.clone();
        if let Some(session) = g.session.as_ref() {
            crate::backup_sync::run(session, &s, true);
        }
        drop(g);
        Ok(crate::p2p::view(&sh.data_dir, on))
    })
    .await
}

#[tauri::command]
pub async fn sync_add_device(state: State<'_, Shared>, id: String, name: String) -> R<crate::p2p::SyncView> {
    let sh = state.inner().clone();
    blocking(move || {
        may_change_sync(&sh)?;
        crate::p2p::add_device(&sh.data_dir, &id, &name)?;
        Ok(crate::p2p::view(&sh.data_dir, true))
    })
    .await
}

#[tauri::command]
pub async fn sync_remove_device(state: State<'_, Shared>, id: String) -> R<crate::p2p::SyncView> {
    let sh = state.inner().clone();
    blocking(move || {
        may_change_sync(&sh)?;
        crate::p2p::remove_device(&sh.data_dir, &id)?;
        Ok(crate::p2p::view(&sh.data_dir, true))
    })
    .await
}

#[tauri::command]
pub async fn sync_dismiss_pending(state: State<'_, Shared>, id: String) -> R<crate::p2p::SyncView> {
    let sh = state.inner().clone();
    blocking(move || {
        may_change_sync(&sh)?;
        crate::p2p::dismiss_pending(&sh.data_dir, &id)?;
        Ok(crate::p2p::view(&sh.data_dir, true))
    })
    .await
}

/// Install a backup as an additional vault on this PC (it stays locked).
/// Existing vaults are never replaced; a vault already on this PC is refused
/// (use "Use this copy" in Backups to replace a vault with a newer copy).
fn restore_as_new_vault(sh: &Shared, backup: &std::path::Path) -> R<()> {
    if sh.lock_inner().session.is_some() {
        return Err("Lock the open vault first.".into());
    }
    let info = duoverrou_core::inspect_backup(backup).map_err(msg)?;
    if crate::vaults::contains_vault_id(&sh.data_dir, &info.vault_id) {
        return Err("This vault is already on this PC.".into());
    }
    let (file, dest) = crate::vaults::new_path(&sh.data_dir);
    duoverrou_core::restore_backup(backup, &dest).map_err(msg)?;
    sh.set_vault_path(dest);
    let _ = crate::vaults::set_last(&sh.data_dir, &file);
    Ok(())
}

// ------------------------------------------------------------------ several vaults

#[tauri::command]
pub fn list_vaults(state: State<'_, Shared>) -> Vec<crate::vaults::VaultRef> {
    crate::vaults::list(&state.data_dir, &state.vault_path())
}

/// Choose which vault the start screen unlocks. Only while locked, and only
/// one of the vaults DuoVerrou itself lists.
#[tauri::command]
pub fn select_vault(state: State<'_, Shared>, file: String) -> R<()> {
    if state.lock_inner().session.is_some() {
        return Err("Lock the open vault first.".into());
    }
    let path = crate::vaults::resolve(&state.data_dir, &file).ok_or("That vault is no longer on this PC.")?;
    state.set_vault_path(path);
    let _ = crate::vaults::set_last(&state.data_dir, &file);
    Ok(())
}

/// Restore on a clean PC from a backup folder (e.g. OneDrive). Picks the most
/// recent DuoVerrou backup in that folder.
#[tauri::command]
pub async fn restore_from_folder(state: State<'_, Shared>, path: String) -> R<()> {
    let sh = state.inner().clone();
    blocking(move || {
        let backup = std::fs::read_dir(PathBuf::from(&path))
            .map_err(|_| "That folder can't be opened.".to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "dvbackup"))
            .filter_map(|p| duoverrou_core::inspect_backup(&p).ok().map(|i| (i.generation, i.modified_at, p)))
            .max_by_key(|(g, m, _)| (*g, *m)) // newest version first, then newest file
            .map(|(_, _, p)| p)
            .ok_or("No DuoVerrou backup was found in that folder.")?;
        restore_as_new_vault(&sh, &backup)
    })
    .await
}

// ------------------------------------------------------------------ rollback alarm

/// The user decides this PC's vault is the one to keep, although a newer
/// version was seen elsewhere. Newer backups are moved aside (kept), never
/// overwritten, and backups then resume.
#[tauri::command]
pub async fn keep_this_vault(state: State<'_, Shared>, passphrase: String) -> R<()> {
    let sh = state.inner().clone();
    let passphrase = Zeroizing::new(passphrase);
    blocking(move || {
        let mut g = sh.lock_inner();
        g.last_activity = Instant::now();
        let settings = g.settings.clone();
        let s = g.session.as_mut().ok_or("LOCKED")?;
        s.verify_passphrase(&passphrase).map_err(msg)?;
        let (targets, _) = crate::backup_sync::run(s, &settings, false);
        let Some(newest) = crate::backup_sync::newest_elsewhere(&targets, s.generation()) else { return Ok(()) };
        s.adopt_as_latest(newest).map_err(msg)?;
        crate::backup_sync::run(s, &settings, true);
        Ok(())
    })
    .await
}

#[derive(Serialize, Clone)]
pub struct BackupCopy {
    kind: &'static str, // "usb" | "folder"
    label: String,
    /// Full path of the .dvbackup file.
    file: String,
    generation: u64,
    modified_at: u64,
}

#[derive(Serialize)]
pub struct CopiesView {
    live_generation: u64,
    copies: Vec<BackupCopy>,
}

/// Every readable backup of this PC's vault on connected drives and in the
/// configured backup folders. Works while locked: only public headers are read.
fn backup_copies(sh: &Shared) -> R<CopiesView> {
    let lv = LockedVault::open(&sh.vault_path()).map_err(msg)?;
    let vid = lv.vault_id();
    let live_generation = lv.header().generation;
    let mut files: Vec<(&'static str, String, PathBuf)> = Vec::new();
    for (d, _) in discovered_drives() {
        let label = if d.label.is_empty() { d.root.to_string_lossy().to_string() } else { format!("{} ({})", d.label, d.root.to_string_lossy()) };
        files.push(("usb", label, KeyFile::backup_path_for(&d.root, &vid)));
    }
    for folder in sh.lock_inner().settings.backup_folders.clone() {
        let dir = PathBuf::from(&folder);
        let label = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or(folder);
        files.push(("folder", label, dir.join(Session::folder_backup_name(&vid))));
    }
    let copies = files
        .into_iter()
        .filter_map(|(kind, label, file)| {
            let info = duoverrou_core::inspect_backup(&file).ok()?;
            let believable = duoverrou_core::vault::plausible_generation(live_generation, info.generation);
            (info.vault_id == hex_id(&vid) && believable).then(|| BackupCopy {
                kind,
                label,
                file: file.to_string_lossy().to_string(),
                generation: info.generation,
                modified_at: info.modified_at,
            })
        })
        .collect();
    Ok(CopiesView { live_generation, copies })
}

#[tauri::command]
pub async fn list_backup_copies(state: State<'_, Shared>) -> R<CopiesView> {
    let sh = state.inner().clone();
    blocking(move || backup_copies(&sh)).await
}

/// Replace this PC's vault with one of the backup copies (normally a newer
/// one). The copy is first proven genuine by unlocking a staged copy with the
/// user's USB key + passphrase or the recovery code: a backup's version number
/// is public and can be forged, so it alone never justifies replacing a
/// working vault (audit N-02). Only then is the current vault kept aside as
/// `vault.replaced-<time>.dvdb` and the verified copy put in its place.
#[tauri::command]
pub async fn use_backup_copy(
    app: AppHandle,
    state: State<'_, Shared>,
    file: String,
    passphrase: Option<String>,
    drive_root: Option<String>,
    recovery_code: Option<String>,
) -> R<()> {
    let sh = state.inner().clone();
    let passphrase = passphrase.map(Zeroizing::new);
    let recovery_code = recovery_code.map(Zeroizing::new);
    blocking(move || {
        // Only a copy the backend itself found is accepted.
        let view = backup_copies(&sh)?;
        let copy = view.copies.into_iter().find(|c| c.file == file).ok_or("That backup is no longer available.")?;
        // Switching exists to recover a newer (or intact) copy. Refusing older
        // ones means the button can never be used to roll the vault back.
        if copy.generation < view.live_generation {
            return Err("That copy is older than the vault on this PC.".into());
        }
        let live = sh.vault_path();
        let staged = sh.data_dir.join("vault.verifying.dvdb");
        let copy_path = std::path::Path::new(&copy.file);
        if let Some(code) = recovery_code.as_ref() {
            duoverrou_core::vault::stage_verified_copy_recovery(copy_path, &staged, code).map_err(msg)?;
        } else {
            let pw = passphrase.as_ref().ok_or("Enter your passphrase to check this copy.")?;
            let key = match drive_root {
                Some(root) => {
                    let root = resolve_drive(&root)?;
                    let vid = LockedVault::open(&live).map_err(msg)?.vault_id();
                    KeyFile::path_for(&root, &vid)
                }
                None => match sh.lock_inner().session.as_ref().map(|s| s.auth().clone()) {
                    Some(AuthMethod::Usb { key_path, .. }) => key_path,
                    _ => return Err("Insert your USB key, or use your recovery code, to check this copy.".into()),
                },
            };
            duoverrou_core::vault::stage_verified_copy_usb(copy_path, &staged, &key, pw).map_err(msg)?;
        }
        // The copy unlocked: it is genuine. Swap it in.
        sh.lock_now(Some(&app), "replaced_with_copy");
        let aside = sh.data_dir.join(format!("vault.replaced-{}.dvdb", duoverrou_core::vault::now()));
        std::fs::rename(&live, &aside).map_err(|e| e.to_string())?;
        if let Err(e) = std::fs::rename(&staged, &live) {
            let _ = std::fs::rename(&aside, &live); // put the original back
            return Err(e.to_string());
        }
        Ok(())
    })
    .await
}
