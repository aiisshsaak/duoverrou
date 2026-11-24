//! Password generation (OS CSPRNG, unbiased rejection sampling) and a simple
//! strength estimate. The estimate is a conservative heuristic (charset
//! entropy with penalties); a zxcvbn-class estimator is planned for Phase 2.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::random_bytes;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const AMBIGUOUS: &str = "Il1O0o|";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        GeneratorOptions {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// Uniform integer in `0..n` without modulo bias.
fn uniform(n: u32) -> u32 {
    assert!(n > 0);
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut b = [0u8; 4];
        random_bytes(&mut b);
        let v = u32::from_le_bytes(b);
        if v < zone {
            return v % n;
        }
    }
}

pub fn generate_password(opts: &GeneratorOptions) -> Zeroizing<String> {
    let filter = |s: &str| -> Vec<char> {
        s.chars().filter(|c| !opts.exclude_ambiguous || !AMBIGUOUS.contains(*c)).collect()
    };
    let mut classes: Vec<Vec<char>> = Vec::new();
    if opts.lowercase {
        classes.push(filter(LOWER));
    }
    if opts.uppercase {
        classes.push(filter(UPPER));
    }
    if opts.digits {
        classes.push(filter(DIGITS));
    }
    if opts.symbols {
        classes.push(filter(SYMBOLS));
    }
    if classes.is_empty() {
        classes.push(filter(LOWER));
    }
    let length = opts.length.clamp(classes.len().max(8), 128);
    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    // Rejection: regenerate until every selected class is present. This keeps
    // the output uniform over the set of acceptable passwords.
    loop {
        let mut out = Zeroizing::new(String::with_capacity(length));
        for _ in 0..length {
            out.push(alphabet[uniform(alphabet.len() as u32) as usize]);
        }
        if classes.iter().all(|cls| out.chars().any(|c| cls.contains(&c))) {
            return out;
        }
    }
}

/// Estimated entropy in bits (heuristic, conservative).
pub fn estimate_bits(pw: &str) -> u32 {
    let len = pw.chars().count();
    if len == 0 {
        return 0;
    }
    let mut pool = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if pw.chars().any(|c| c.is_ascii_punctuation() || c == ' ') {
        pool += 33;
    }
    if pw.chars().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let mut distinct: Vec<char> = pw.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    // Penalise low character variety (e.g. "aaaaaaaaaaaa", "abcabcabc").
    let effective_len = len.min(distinct.len() * 3);
    let bits = effective_len as f64 * (pool.max(1) as f64).log2();
    let lower = pw.to_lowercase();
    let common = ["password", "qwerty", "123456", "letmein", "admin", "welcome", "azerty"];
    let penalty = if common.iter().any(|w| lower.contains(w)) { 0.5 } else { 1.0 };
    (bits * penalty) as u32
}

pub const WEAK_BELOW_BITS: u32 = 60;
