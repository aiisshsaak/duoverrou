//! Security test suite. All credentials here are synthetic.
//! USB drives are simulated with temporary directories: the key-file logic
//! is filesystem-agnostic, and real-drive behaviour is covered by the manual
//! test plan in docs/TESTING_STRATEGY.md.

mod primitives;
mod vault_tests;
mod integrity_tests;
mod audit_tests;
mod audit2_tests;
mod finance_tests;

use std::path::PathBuf;
use tempfile::TempDir;

use crate::entry::EntryInput;
use crate::format::KdfPolicy;
use crate::keyfile::KeyFile;
use crate::recovery::RecoveryCode;
use crate::vault::{create_vault, CreateOptions, Session};

pub const PW: &str = "synthetic horse battery staple 01";
pub const PW2: &str = "another synthetic passphrase 02";
pub const SECRET: &str = "SYNTHETIC-pw-Zx81-not-a-real-password";

pub struct Env {
    pub _dir: TempDir,
    pub root: PathBuf,
    pub vault: PathBuf,
    pub usb1: PathBuf,
    pub usb2: PathBuf,
    pub usb3: PathBuf,
}

impl Env {
    pub fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mk = |n: &str| {
            let p = root.join(n);
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        Env {
            vault: root.join("pc").join("vault.dvdb"),
            usb1: mk("usb1"),
            usb2: mk("usb2"),
            usb3: mk("usb3"),
            root,
            _dir: dir,
        }
    }

    pub fn key1(&self, s: &Session) -> PathBuf {
        KeyFile::path_for(&self.usb1, &s.vault_id())
    }
}

pub fn create(env: &Env) -> (Session, RecoveryCode) {
    create_vault(CreateOptions {
        path: &env.vault,
        passphrase: PW,
        master_usb_root: &env.usb1,
        master_label: "USB 01 (synthetic)",
        kdf: KdfPolicy::insecure_for_tests(),
    })
    .unwrap()
}

pub fn sample_entry(title: &str, password: &str) -> EntryInput {
    let mut e = EntryInput::default();
    e.title = title.into();
    e.domain = "accounts.example.test".into();
    e.username = "synthetic.user".into();
    e.password = password.into();
    e.email = "synthetic.user@example.test".into();
    e.notes = "synthetic note".into();
    e.category = "Testing".into();
    e
}
