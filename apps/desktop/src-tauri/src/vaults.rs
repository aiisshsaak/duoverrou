//! Several independent vaults on one PC (e.g. "Personal", "Work").
//!
//! Each vault is its own encrypted file with its own USB keys, passphrase
//! and recovery code; nothing is shared between them. The first vault keeps
//! its historical location (`<data dir>\vault.dvdb`, never moved or
//! converted); additional vaults live in `<data dir>\vaults\<random>.dvdb`.
//! `vaults.json` holds only display names and the last vault used. Names
//! are not secret (they are shown before unlocking); they never contain keys.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const DEFAULT_FILE: &str = "vault.dvdb";
const DIR: &str = "vaults";
const REGISTRY: &str = "vaults.json";
const MAX_NAME_CHARS: usize = 40;

#[derive(Default, Serialize, Deserialize)]
struct Registry {
    names: BTreeMap<String, String>,
    last: Option<String>,
}

fn load(data_dir: &Path) -> Registry {
    std::fs::read(data_dir.join(REGISTRY)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(data_dir: &Path, r: &Registry) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(r).map_err(|e| e.to_string())?;
    let tmp = data_dir.join("vaults.json.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, data_dir.join(REGISTRY)).map_err(|e| e.to_string())
}

/// Every vault file on this PC as (id used by the UI, full path), first vault first.
/// Only these exact locations count; anything else in the folder (kept-aside
/// copies such as `vault.replaced-*.dvdb`) is not a vault of this list.
pub fn files(data_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let first = data_dir.join(DEFAULT_FILE);
    if first.is_file() {
        out.push((DEFAULT_FILE.to_string(), first));
    }
    if let Ok(rd) = std::fs::read_dir(data_dir.join(DIR)) {
        let mut more: Vec<(String, PathBuf)> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "dvdb"))
            .filter_map(|p| Some((format!("{DIR}/{}", p.file_name()?.to_str()?), p)))
            .collect();
        more.sort_by_key(|(_, p)| std::fs::metadata(p).and_then(|m| m.created()).ok());
        out.extend(more);
    }
    out
}

/// Path of a vault the UI refers to. Only vaults returned by `files` are
/// accepted, so the UI can never point DuoVerrou at an arbitrary file.
pub fn resolve(data_dir: &Path, file: &str) -> Option<PathBuf> {
    files(data_dir).into_iter().find(|(f, _)| f == file).map(|(_, p)| p)
}

/// Where a new or restored vault goes: the historical location while it is
/// free, otherwise a new file in `vaults\`. Never an existing file.
pub fn new_path(data_dir: &Path) -> (String, PathBuf) {
    let first = data_dir.join(DEFAULT_FILE);
    if !first.exists() {
        return (DEFAULT_FILE.to_string(), first);
    }
    loop {
        let name = format!("{}.dvdb", hex::encode(duoverrou_core::crypto::random_array::<6>()));
        let p = data_dir.join(DIR).join(&name);
        if !p.exists() {
            return (format!("{DIR}/{name}"), p);
        }
    }
}

pub fn clean_name(name: &str) -> String {
    let n: String = name.trim().chars().filter(|c| !c.is_control()).take(MAX_NAME_CHARS).collect();
    n.trim().to_string()
}

pub fn set_name(data_dir: &Path, file: &str, name: &str) -> Result<(), String> {
    let mut r = load(data_dir);
    let name = clean_name(name);
    if name.is_empty() {
        r.names.remove(file);
    } else {
        r.names.insert(file.to_string(), name);
    }
    save(data_dir, &r)
}

pub fn set_last(data_dir: &Path, file: &str) -> Result<(), String> {
    let mut r = load(data_dir);
    r.last = Some(file.to_string());
    save(data_dir, &r)
}

/// The vault to preselect at start: the last one used, else the first one.
pub fn initial(data_dir: &Path) -> PathBuf {
    let r = load(data_dir);
    r.last
        .and_then(|f| resolve(data_dir, &f))
        .or_else(|| files(data_dir).into_iter().next().map(|(_, p)| p))
        .unwrap_or_else(|| data_dir.join(DEFAULT_FILE))
}

#[derive(Serialize, Clone)]
pub struct VaultRef {
    pub file: String,
    pub name: String,
    /// Public vault id (hex), to tell vaults apart and match USB keys.
    pub vault_id: String,
    pub current: bool,
}

pub fn list(data_dir: &Path, current: &Path) -> Vec<VaultRef> {
    let names = load(data_dir).names;
    files(data_dir)
        .into_iter()
        .enumerate()
        .map(|(i, (file, path))| {
            let vault_id = duoverrou_core::LockedVault::open(&path).map(|v| hex::encode(v.vault_id())).unwrap_or_default();
            VaultRef {
                name: names.get(&file).cloned().unwrap_or_else(|| if i == 0 { "My vault".into() } else { format!("Vault {}", i + 1) }),
                current: path == current,
                file,
                vault_id,
            }
        })
        .collect()
}

/// Vault ids already present, to refuse restoring a duplicate.
pub fn contains_vault_id(data_dir: &Path, vault_id: &str) -> bool {
    files(data_dir)
        .iter()
        .any(|(_, p)| duoverrou_core::LockedVault::open(p).is_ok_and(|v| hex::encode(v.vault_id()) == vault_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_vaults_never_overwrite_and_only_listed_files_resolve() {
        let dir = std::env::temp_dir().join(format!("dv-vaults-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (f1, p1) = new_path(&dir);
        assert_eq!(f1, "vault.dvdb");
        std::fs::write(&p1, b"x").unwrap();
        let (f2, p2) = new_path(&dir);
        assert!(f2.starts_with("vaults/") && p2 != p1);
        std::fs::create_dir_all(p2.parent().unwrap()).unwrap();
        std::fs::write(&p2, b"x").unwrap();
        std::fs::write(dir.join("vault.replaced-1.dvdb"), b"x").unwrap();
        assert_eq!(files(&dir).len(), 2, "kept-aside copies are not vaults");
        assert!(resolve(&dir, &f2).is_some());
        assert!(resolve(&dir, "../../Windows/win.ini").is_none());
        assert!(resolve(&dir, "vault.replaced-1.dvdb").is_none());
        set_name(&dir, &f2, "  Work\u{7}  ").unwrap();
        set_last(&dir, &f2).unwrap();
        assert_eq!(initial(&dir), p2);
        assert_eq!(list(&dir, &p2)[1].name, "Work");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
