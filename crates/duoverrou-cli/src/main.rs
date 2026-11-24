//! Developer harness (not the product UI — the product is the desktop app).
//! `duoverrou-cli bench-kdf` measures Argon2id cost on this machine.
//! `duoverrou-cli drives` lists removable drives and DuoVerrou files on them.

use std::time::Instant;
use duoverrou_core::format::KdfParams;

fn bench(m_kib: u32, t: u32, p: u32) -> u128 {
    let params = KdfParams { alg: "argon2id".into(), v: 0x13, m_kib, t, p, salt: vec![7; 16] };
    let start = Instant::now();
    duoverrou_core::crypto::derive_passphrase_key(b"benchmark passphrase", &params).expect("argon2");
    start.elapsed().as_millis()
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("bench-kdf") => {
            println!("m_MiB  t  p   ms");
            for (m, t, p) in [(64, 3, 4), (128, 3, 4), (256, 3, 4), (256, 4, 4), (512, 3, 4)] {
                println!("{:>5} {:>2} {:>2} {:>5}", m, t, p, bench(m * 1024, t, p));
            }
            let chosen = duoverrou_core::KdfPolicy::production().params().expect("calibrate");
            println!("production policy would choose: m={} MiB t={} p={}", chosen.m_kib / 1024, chosen.t, chosen.p);
        }
        Some("drives") => {
            for d in duoverrou_core::usb::list_removable_drives() {
                println!("{} [{}] keys={:?} backups={:?}", d.root.display(), d.label, d.key_files, d.has_backup);
            }
        }
        _ => eprintln!("usage: duoverrou-cli <bench-kdf|drives>"),
    }
}
