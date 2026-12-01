//! Bundled Syncthing: device-to-device backup sync with no company or server
//! in the middle (docs/DECENTRALIZED_SYNC.md).
//!
//! DuoVerrou ships the official, signed Syncthing release (pinned version,
//! hash-checked by scripts/fetch-syncthing.ps1 at build time and again here
//! before every launch). It runs a private Syncthing instance with its own
//! home folder, separate from any Syncthing the user installed themselves,
//! and controls it through Syncthing's local REST API (127.0.0.1 only, API
//! key). Only encrypted `.dvbackup` files are ever placed in the shared folder.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "v2.1.7";
/// SHA-256 of the bundled syncthing.exe (must match scripts/fetch-syncthing.ps1).
const EXE_SHA256: &str = "cd9aea20afda2b9bdba5aff2e6ac964ed5c2e741ed4ceb48ad9e1be096ca7891";
pub const FOLDER_ID: &str = "duoverrou-backups";
const FOLDER_LABEL: &str = "DuoVerrou Backups";
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "DuoVerrou Sync";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Command-line switch: verify and start the private Syncthing, then exit.
pub const START_SYNC_ARG: &str = "--start-sync";

/// The bundled binary, installed next to DuoVerrou (Tauri "externalBin").
pub fn exe_path() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.parent()?.join("syncthing.exe");
    p.is_file().then_some(p)
}

pub fn home(data_dir: &Path) -> PathBuf {
    data_dir.join("syncthing")
}

/// Folder shared with the user's other devices; DuoVerrou writes its
/// encrypted backup file here like any other backup folder.
pub fn folder_path(data_dir: &Path) -> PathBuf {
    data_dir.join("Synced backups")
}

#[derive(Debug, PartialEq, Eq)]
enum PortOwner {
    Free,
    Ours(()),
    Other,
}

/// Who listens on 127.0.0.1:`port`: nobody, DuoVerrou's bundled
/// syncthing.exe, or anything else (including processes of other users,
/// whose image path cannot be read and which are therefore "Other").
fn port_owner(port: u16) -> PortOwner {
    let Some(exe) = exe_path() else { return PortOwner::Other };
    let pids = listener_pids(port);
    if pids.is_empty() {
        return PortOwner::Free;
    }
    if pids.iter().all(|pid| process_image(*pid).is_some_and(|img| same_file(&img, &exe))) {
        PortOwner::Ours(())
    } else {
        PortOwner::Other
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x.to_string_lossy().eq_ignore_ascii_case(&y.to_string_lossy()),
        _ => false,
    }
}

/// PIDs of every IPv4 TCP listener on `port` (any local address).
#[cfg(windows)]
fn listener_pids(port: u16) -> Vec<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER};
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut size: u32 = 0;
    // SAFETY: first call only reports the required buffer size.
    unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) };
    // u32 buffer: correctly aligned for MIB_TCPTABLE_OWNER_PID.
    let mut buf = vec![0u32; (size as usize).div_ceil(4) + 64];
    size = (buf.len() * 4) as u32;
    // SAFETY: buffer is large enough and aligned; the API fills the table.
    let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) };
    if rc != 0 {
        return vec![u32::MAX]; // unknown: treat as "someone else"
    }
    // SAFETY: the API wrote a valid table with dwNumEntries rows.
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize) };
    rows.iter().filter(|r| u16::from_be(r.dwLocalPort as u16) == port).map(|r| r.dwOwningPid).collect()
}

#[cfg(not(windows))]
fn listener_pids(_port: u16) -> Vec<u32> {
    Vec::new()
}

#[cfg(windows)]
fn process_image(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: handle checked and closed; buffer length passed in/out.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

#[cfg(not(windows))]
fn process_image(_pid: u32) -> Option<PathBuf> {
    None
}

/// Move the private instance's web interface to a new free loopback port.
fn move_gui_port(data_dir: &Path) -> Result<(), String> {
    let cfg = home(data_dir).join("config.xml");
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?.port();
    let xml = std::fs::read_to_string(&cfg).map_err(|e| e.to_string())?;
    let gui = between(&xml, "<gui ", "</gui>").ok_or("Unexpected Syncthing settings.")?;
    let old = between(gui, "<address>", "</address>").ok_or("Unexpected Syncthing settings.")?.to_string();
    let xml = xml.replacen(&format!("<address>{old}</address>"), &format!("<address>127.0.0.1:{port}</address>"), 1);
    std::fs::write(&cfg, xml).map_err(|e| e.to_string())
}

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn verify_exe(p: &Path) -> Result<(), String> {
    let bytes = std::fs::read(p).map_err(|e| format!("Cannot read the bundled Syncthing: {e}"))?;
    if hex::encode(Sha256::digest(&bytes)) != EXE_SHA256 {
        return Err("The bundled Syncthing program has been modified or damaged, so DuoVerrou will not start it. Reinstall DuoVerrou.".into());
    }
    Ok(())
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let i = s.find(open)? + open.len();
    let j = s[i..].find(close)? + i;
    Some(&s[i..j])
}

/// Local REST endpoint of our private instance, read from its config.xml.
pub struct Api {
    base: String,
    key: String,
    port: u16,
    agent: ureq::Agent,
}

impl Api {
    pub fn load(data_dir: &Path) -> Option<Api> {
        let xml = std::fs::read_to_string(home(data_dir).join("config.xml")).ok()?;
        let gui = between(&xml, "<gui ", "</gui>")?;
        let addr = between(gui, "<address>", "</address>")?.trim().to_string();
        let key = between(gui, "<apikey>", "</apikey>")?.trim().to_string();
        // Never talk to anything but the loopback interface.
        if !addr.starts_with("127.0.0.1:") || key.is_empty() {
            return None;
        }
        let port: u16 = addr.strip_prefix("127.0.0.1:")?.parse().ok()?;
        let agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(5))).build().into();
        Some(Api { base: format!("http://{addr}"), key, port, agent })
    }

    /// The endpoint, only if the process listening on its port is DuoVerrou's
    /// own bundled syncthing.exe (audit N-01). The API key is never sent to
    /// anything else: another program or another Windows user could have
    /// taken the port to collect the key.
    pub fn connect(data_dir: &Path) -> Option<Api> {
        let api = Api::load(data_dir)?;
        let exe = exe_path()?;
        let _ = &exe;
        (cfg!(not(windows)) || port_owner(api.port) == PortOwner::Ours(())).then_some(api)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{}{path}", self.base);
        let err = |e: ureq::Error| format!("Syncthing did not answer ({e}).");
        let mut resp = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("X-API-Key", &self.key).call().map_err(err)?,
            ("DELETE", _) => self.agent.delete(&url).header("X-API-Key", &self.key).call().map_err(err)?,
            (m, b) => {
                let b = b.unwrap_or(Value::Null).to_string();
                let req = match m {
                    "POST" => self.agent.post(&url),
                    "PUT" => self.agent.put(&url),
                    _ => self.agent.patch(&url),
                };
                req.header("X-API-Key", &self.key).header("Content-Type", "application/json").send(b).map_err(err)?
            }
        };
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    fn bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        let mut resp = self
            .agent
            .get(&format!("{}{path}", self.base))
            .header("X-API-Key", &self.key)
            .call()
            .map_err(|e| format!("Syncthing did not answer ({e})."))?;
        resp.body_mut().read_to_vec().map_err(|e| e.to_string())
    }

    pub fn ping(&self) -> bool {
        self.call("GET", "/rest/system/ping", None).is_ok_and(|v| v["ping"] == "pong")
    }
}

/// Create the private instance's keys and config on first use, on a free
/// loopback port so it never clashes with a Syncthing the user runs.
fn ensure_generated(exe: &Path, data_dir: &Path) -> Result<(), String> {
    let h = home(data_dir);
    let cfg = h.join("config.xml");
    if cfg.is_file() {
        return Ok(());
    }
    std::fs::create_dir_all(&h).map_err(|e| e.to_string())?;
    // GUI credentials are set at creation, so the web interface is never
    // open without a password, not even for the first seconds (audit N-09).
    let mut pw = [0u8; 24];
    getrandom_fill(&mut pw)?;
    let out = hidden(Command::new(exe).arg("generate").arg(format!("--home={}", h.display())).arg("--gui-user=duoverrou").arg(format!("--gui-password={}", hex::encode(pw))))
        .output()
        .map_err(|e| format!("Could not start Syncthing: {e}"))?;
    if !out.status.success() || !cfg.is_file() {
        return Err("Syncthing could not create its settings.".into());
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?.port();
    let xml = std::fs::read_to_string(&cfg).map_err(|e| e.to_string())?;
    let old = between(&xml, "<address>", "</address>").ok_or("Unexpected Syncthing settings.")?.to_string();
    let xml = xml.replacen(&format!("<address>{old}</address>"), &format!("<address>127.0.0.1:{port}</address>"), 1);
    std::fs::write(&cfg, xml).map_err(|e| e.to_string())
}

fn serve_args(data_dir: &Path) -> Vec<String> {
    vec![
        "serve".into(),
        format!("--home={}", home(data_dir).display()),
        "--no-browser".into(),
        "--no-upgrade".into(),
        "--no-console".into(),
    ]
}

/// Start the private instance if needed and apply DuoVerrou's settings.
pub fn start(data_dir: &Path) -> Result<Api, String> {
    let exe = exe_path().ok_or("Syncthing is not included in this copy of DuoVerrou. Reinstall DuoVerrou.")?;
    verify_exe(&exe)?;
    ensure_generated(&exe, data_dir)?;
    let mut api = Api::load(data_dir).ok_or("Unexpected Syncthing settings.")?;
    match port_owner(api.port) {
        PortOwner::Ours(()) => {}
        owner => {
            // Port taken by something else (audit N-01), or still the
            // well-known default 8384 from an older configuration (N-14):
            // move to a fresh random port before starting. The key is never
            // sent to whoever holds the old one.
            if owner == PortOwner::Other || api.port == 8384 {
                move_gui_port(data_dir)?;
                api = Api::load(data_dir).ok_or("Unexpected Syncthing settings.")?;
            }
        }
    }
    if port_owner(api.port) != PortOwner::Ours(()) {
        // No inherited handles: Syncthing outlives DuoVerrou and must not hold
        // its console or pipes open.
        hidden(Command::new(&exe).args(serve_args(data_dir)))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Could not start Syncthing: {e}"))?;
        let t = Instant::now();
        while !(port_owner(api.port) == PortOwner::Ours(()) && api.ping()) {
            if t.elapsed() > Duration::from_secs(20) {
                return Err("Syncthing did not start. Restart your computer and try again.".into());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    configure(&api, data_dir)?;
    Ok(api)
}

fn configure(api: &Api, data_dir: &Path) -> Result<(), String> {
    // No usage reports, no crash reports, no self-upgrades (DuoVerrou updates
    // ship a new verified Syncthing), never open a browser, no router port mapping.
    api.call("PATCH", "/rest/config/options", Some(json!({
        "urAccepted": -1, "crashReportingEnabled": false, "autoUpgradeIntervalH": 0, "startBrowser": false,
        // Do not ask the home router (UPnP / NAT-PMP) to open ports to this PC;
        // relays and direct connections still work.
        "natEnabled": false
    })))?;
    // The web interface on 127.0.0.1 is reachable by every process and every
    // Windows user on this PC. Without a GUI password anyone could open it in
    // a browser and share the backup folder with their own device. Set a
    // random password nobody knows; DuoVerrou itself uses the API key.
    let gui = api.call("GET", "/rest/config/gui", None)?;
    if gui["user"].as_str().unwrap_or_default().is_empty() || gui["password"].as_str().unwrap_or_default().is_empty() {
        let mut pw = [0u8; 24];
        getrandom_fill(&mut pw)?;
        api.call("PATCH", "/rest/config/gui", Some(json!({ "user": "duoverrou", "password": hex::encode(pw) })))?;
    }
    let dir = folder_path(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let existing = api.call("GET", &format!("/rest/config/folders/{FOLDER_ID}"), None);
    if existing.is_err() {
        // Simple versioning keeps the last 10 versions of every file, so a
        // deletion or bad file arriving from another device can be undone.
        api.call("PUT", &format!("/rest/config/folders/{FOLDER_ID}"), Some(json!({
            "id": FOLDER_ID, "label": FOLDER_LABEL, "path": dir.to_string_lossy(), "type": "sendreceive",
            "versioning": { "type": "simple", "params": { "keep": "10" } }
        })))?;
    }
    Ok(())
}

pub fn stop(data_dir: &Path) {
    if let Some(api) = Api::connect(data_dir) {
        let _ = api.call("POST", "/rest/system/shutdown", None);
    }
}

/// Keep syncing after DuoVerrou closes: start the private instance at
/// Windows sign-in (current user only). The entry runs DuoVerrou itself in a
/// headless `--start-sync` mode rather than syncthing.exe directly, so the
/// bundled binary's hash is verified before every launch, sign-in included.
pub fn set_autostart(data_dir: &Path, on: bool) -> Result<(), String> {
    set_autostart_value(data_dir, on, RUN_VALUE)
}

/// `value` is the registry value name; tests use their own name so they can
/// never touch the user's real sign-in entry (audit N-07).
fn set_autostart_value(data_dir: &Path, on: bool, value: &str) -> Result<(), String> {
    // Full path: never resolve "reg" through the search path.
    let reg = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join("System32").join("reg.exe");
    let mut cmd = Command::new(reg);
    if on {
        let app = std::env::current_exe().map_err(|e| e.to_string())?;
        let line = format!("\"{}\" {START_SYNC_ARG} \"{}\"", app.display(), data_dir.display());
        cmd.args(["add", RUN_KEY, "/v", value, "/t", "REG_SZ", "/d", &line, "/f"]);
    } else {
        cmd.args(["delete", RUN_KEY, "/v", value, "/f"]);
    }
    let out = hidden(&mut cmd).output().map_err(|e| e.to_string())?;
    if on && !out.status.success() {
        return Err("Could not set Syncthing to start with Windows.".into());
    }
    Ok(())
}

/// Accepts a Syncthing device ID with or without dashes/spaces and returns
/// the canonical form (8 groups of 7 base32 characters).
pub fn normalize_device_id(s: &str) -> Option<String> {
    let raw: String = s.chars().filter(|c| !matches!(c, '-' | ' ' | '\t' | '\r' | '\n')).collect::<String>().to_ascii_uppercase();
    if raw.len() != 56 || !raw.chars().all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)) {
        return None;
    }
    Some(raw.as_bytes().chunks(7).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-"))
}

#[derive(Serialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub connected: bool,
}

#[derive(Serialize)]
pub struct PendingView {
    pub id: String,
    pub name: String,
    pub address: String,
}

#[derive(Serialize)]
pub struct SyncView {
    pub bundled: bool,
    pub enabled: bool,
    pub running: bool,
    pub version: &'static str,
    pub device_id: Option<String>,
    /// PNG QR code of this PC's device ID, as a data: URL (for phone apps).
    pub qr: Option<String>,
    pub devices: Vec<DeviceView>,
    pub pending: Vec<PendingView>,
    pub folder: String,
    /// Backup files currently in the shared folder (e.g. arrived from another device).
    pub backups_in_folder: usize,
    pub error: Option<String>,
}

pub fn view(data_dir: &Path, enabled: bool) -> SyncView {
    let folder = folder_path(data_dir);
    let backups_in_folder = std::fs::read_dir(&folder)
        .map(|d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x == duoverrou_core::keyfile::BACKUP_EXT)).count())
        .unwrap_or(0);
    let mut v = SyncView {
        bundled: exe_path().is_some(),
        enabled,
        running: false,
        version: VERSION,
        device_id: None,
        qr: None,
        devices: Vec::new(),
        pending: Vec::new(),
        folder: folder.to_string_lossy().to_string(),
        backups_in_folder,
        error: None,
    };
    if !enabled {
        return v;
    }
    let Some(api) = Api::connect(data_dir).filter(|a| a.ping()) else { return v };
    v.running = true;
    let status = api.call("GET", "/rest/system/status", None).unwrap_or(Value::Null);
    let my = status["myID"].as_str().map(str::to_string);
    if let Some(id) = &my {
        v.qr = api.bytes(&format!("/qr/?text={id}")).ok().map(|png| format!("data:image/png;base64,{}", base64(&png)));
    }
    let conns = api.call("GET", "/rest/system/connections", None).unwrap_or(Value::Null);
    if let Ok(Value::Array(devs)) = api.call("GET", "/rest/config/devices", None) {
        for d in devs {
            let id = d["deviceID"].as_str().unwrap_or_default().to_string();
            if Some(&id) == my.as_ref() {
                continue;
            }
            v.devices.push(DeviceView {
                connected: conns["connections"][&id]["connected"].as_bool().unwrap_or(false),
                name: d["name"].as_str().unwrap_or_default().to_string(),
                id,
            });
        }
    }
    if let Ok(Value::Object(p)) = api.call("GET", "/rest/cluster/pending/devices", None) {
        for (id, d) in p {
            v.pending.push(PendingView {
                name: d["name"].as_str().unwrap_or_default().to_string(),
                address: d["address"].as_str().unwrap_or_default().to_string(),
                id,
            });
        }
    }
    v.device_id = my;
    v
}

/// Pair a device and share the backup folder with it.
pub fn add_device(data_dir: &Path, id: &str, name: &str) -> Result<(), String> {
    let id = normalize_device_id(id).ok_or("That is not a valid device ID. It looks like XXXXXXX-XXXXXXX-… (8 groups of 7 letters and digits).")?;
    let api = Api::connect(data_dir).filter(|a| a.ping()).ok_or("Device sync is not running.")?;
    let name = if name.trim().is_empty() { "My device" } else { name.trim() };
    api.call("POST", "/rest/config/devices", Some(json!({ "deviceID": id, "name": name })))?;
    let folder = api.call("GET", &format!("/rest/config/folders/{FOLDER_ID}"), None)?;
    let mut devices: Vec<Value> = folder["devices"].as_array().cloned().unwrap_or_default();
    if !devices.iter().any(|d| d["deviceID"] == id.as_str()) {
        devices.push(json!({ "deviceID": id }));
    }
    api.call("PATCH", &format!("/rest/config/folders/{FOLDER_ID}"), Some(json!({ "devices": devices })))?;
    Ok(())
}

pub fn remove_device(data_dir: &Path, id: &str) -> Result<(), String> {
    let id = normalize_device_id(id).ok_or("Invalid device ID.")?;
    let api = Api::connect(data_dir).filter(|a| a.ping()).ok_or("Device sync is not running.")?;
    api.call("DELETE", &format!("/rest/config/devices/{id}"), None)?;
    Ok(())
}

pub fn dismiss_pending(data_dir: &Path, id: &str) -> Result<(), String> {
    let id = normalize_device_id(id).ok_or("Invalid device ID.")?;
    let api = Api::connect(data_dir).filter(|a| a.ping()).ok_or("Device sync is not running.")?;
    api.call("DELETE", &format!("/rest/cluster/pending/devices?device={id}"), None)?;
    Ok(())
}

fn getrandom_fill(buf: &mut [u8]) -> Result<(), String> {
    duoverrou_core::crypto::random_bytes(buf);
    Ok(())
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_ids_are_normalized_and_validated() {
        let id = "MFZWI3D-BONSGYC-YLTMRWG-C43ENR5-QXGZDMM-FZWI3DP-BONSGYY-LTMRWAD";
        assert_eq!(normalize_device_id(id).as_deref(), Some(id));
        assert_eq!(normalize_device_id(&id.replace('-', " ").to_lowercase()).as_deref(), Some(id));
        assert!(normalize_device_id("MFZWI3D-BONSGYC").is_none());
        assert!(normalize_device_id(&id.replace('M', "1")).is_none(), "1 is not base32");
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn gui_address_is_read_from_config() {
        let dir = std::env::temp_dir().join(format!("dv-p2p-{}", std::process::id()));
        std::fs::create_dir_all(home(&dir)).unwrap();
        std::fs::write(home(&dir).join("config.xml"), "<configuration><gui enabled=\"true\"><address>127.0.0.1:18399</address><apikey>k3y</apikey></gui></configuration>").unwrap();
        let api = Api::load(&dir).unwrap();
        assert_eq!(api.base, "http://127.0.0.1:18399");
        // A non-loopback address is refused.
        std::fs::write(home(&dir).join("config.xml"), "<gui enabled=\"true\"><address>0.0.0.0:8384</address><apikey>k</apikey></gui>").unwrap();
        assert!(Api::load(&dir).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// End-to-end test with the real bundled Syncthing (run with
    /// `cargo test -- --ignored`, after scripts/fetch-syncthing.ps1): two
    /// private instances pair with each other and a synthetic backup file
    /// written on one arrives on the other.
    #[test]
    #[ignore]
    fn two_instances_pair_and_sync_a_backup() {
        let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let bundled = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/syncthing-x86_64-pc-windows-msvc.exe");
        std::fs::copy(&bundled, exe_dir.join("syncthing.exe")).unwrap();
        let root = std::env::temp_dir().join(format!("dv-p2p-e2e-{}", std::process::id()));
        let (a, b) = (root.join("a"), root.join("b"));
        start(&a).unwrap();
        start(&b).unwrap();
        // The web interface must not be usable without credentials.
        let base = Api::load(&a).unwrap().base;
        let anon = ureq::get(&format!("{base}/rest/system/status")).call();
        assert!(anon.is_err(), "REST without API key must be refused");
        // Audit DV-08: an anonymous local client could take the web
        // interface's CSRF token and drive the REST API. Must now be refused.
        let page = ureq::get(&format!("{base}/")).call().unwrap();
        let cookie = page
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with("CSRF-Token-"))
            .map(|c| c.split(';').next().unwrap().to_string())
            .expect("CSRF cookie");
        let (name, value) = cookie.split_once('=').unwrap();
        let anon = ureq::get(&format!("{base}/rest/config/devices"))
            .header("Cookie", &cookie)
            .header(&format!("X-{name}"), value)
            .call();
        assert!(anon.is_err(), "anonymous REST with the GUI's CSRF token must be refused");
        let (va, vb) = (view(&a, true), view(&b, true));
        assert!(va.running && vb.running && va.qr.is_some());
        let (ida, idb) = (va.device_id.unwrap(), vb.device_id.unwrap());
        assert_ne!(ida, idb);
        add_device(&a, &idb, "Synthetic B").unwrap();
        add_device(&b, &ida, "Synthetic A").unwrap();
        std::fs::write(folder_path(&a).join("0123abcd.dvbackup"), b"SYNTHETIC encrypted backup bytes").unwrap();
        let arrived = folder_path(&b).join("0123abcd.dvbackup");
        let t = Instant::now();
        while !arrived.is_file() && t.elapsed() < Duration::from_secs(45) {
            std::thread::sleep(Duration::from_millis(500));
        }
        let ok = arrived.is_file();
        for (n, d) in [("A", &a), ("B", &b)] {
            let api = Api::connect(d).expect("connect");
            eprintln!("DIAG {n} folder cfg devices: {}", api.call("GET", &format!("/rest/config/folders/{FOLDER_ID}"), None).unwrap()["devices"]);
            eprintln!("DIAG {n} db status: {}", api.call("GET", &format!("/rest/db/status?folder={FOLDER_ID}"), None).unwrap());
            eprintln!("DIAG {n} pending folders: {}", api.call("GET", "/rest/cluster/pending/folders", None).unwrap());
            eprintln!("DIAG {n} folder errors: {}", api.call("GET", &format!("/rest/folder/errors?folder={FOLDER_ID}"), None).unwrap());
        }
        let connected = view(&a, true).devices.iter().any(|d| d.connected);
        stop(&a);
        stop(&b);
        std::thread::sleep(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
        assert!(connected, "the two instances never connected");
        assert!(ok, "backup file did not arrive on the paired device");
    }

    /// Writes the sign-in entry, reads it back, removes it (`--ignored`).
    #[test]
    #[ignore]
    fn autostart_entry_round_trip() {
        // Uses its own value name: the user's real "DuoVerrou Sync" entry is
        // never read, written or deleted by tests (audit N-07).
        const TEST_VALUE: &str = "DuoVerrou Sync (test only)";
        let real_before = Command::new("reg").args(["query", RUN_KEY, "/v", RUN_VALUE]).output().unwrap().stdout;
        let dir = std::env::temp_dir().join("dv p2p autostart");
        set_autostart_value(&dir, true, TEST_VALUE).unwrap();
        let out = Command::new("reg").args(["query", RUN_KEY, "/v", TEST_VALUE]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        set_autostart_value(&dir, false, TEST_VALUE).unwrap();
        let gone = !Command::new("reg").args(["query", RUN_KEY, "/v", TEST_VALUE]).output().unwrap().status.success();
        let real_after = Command::new("reg").args(["query", RUN_KEY, "/v", RUN_VALUE]).output().unwrap().stdout;
        println!("{text}");
        assert!(text.contains("\" --start-sync \""), "{text}");
        assert!(!text.contains("syncthing.exe"), "sign-in must go through DuoVerrou's hash check: {text}");
        assert!(text.contains("dv p2p autostart"));
        assert!(gone);
        assert_eq!(real_before, real_after, "the real sign-in entry must be untouched");
    }
}
