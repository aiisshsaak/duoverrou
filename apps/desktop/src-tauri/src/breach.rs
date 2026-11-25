//! Opt-in check of stored passwords against the "Pwned Passwords" list of
//! Have I Been Pwned, using its k-anonymity range API.
//!
//! What leaves the PC: the first 5 hex characters of the password's SHA-1
//! hash, nothing else (no password, no full hash, no username, no email).
//! The service answers with every leaked hash sharing that prefix (padded to
//! a random size), and the comparison happens here. Results stay in memory
//! and are dropped when the vault locks.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::Serialize;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::state::Shared;
use duoverrou_core::Session;

const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const USER_AGENT: &str = "DuoVerrou-Desktop";

/// Upper-case hex SHA-1, as used by the service.
pub fn sha1_hex(password: &str) -> Zeroizing<String> {
    Zeroizing::new(hex::encode_upper(Sha1::digest(password.as_bytes())))
}

/// Parse a range response ("SUFFIX:COUNT" per line). Padding lines have a
/// count of 0 and are ignored.
pub fn parse_range(body: &str) -> HashMap<String, u64> {
    body.lines()
        .filter_map(|l| {
            let (suffix, count) = l.trim().split_once(':')?;
            let n: u64 = count.trim().parse().ok()?;
            (n > 0 && suffix.len() == 35).then(|| (suffix.to_ascii_uppercase(), n))
        })
        .collect()
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(USER_AGENT)
        .build()
        .into()
}

fn fetch_range(agent: &ureq::Agent, prefix: &str) -> Result<HashMap<String, u64>, String> {
    let mut resp = agent
        .get(&format!("{RANGE_URL}{prefix}"))
        .header("Add-Padding", "true")
        .call()
        .map_err(|_| "Could not reach the leak-check service (api.pwnedpasswords.com). Check your internet connection and try again.".to_string())?;
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|_| "The leak-check service sent an unreadable answer. Try again later.".to_string())?;
    Ok(parse_range(&body))
}

/// How many times `password` appears in known breaches (0 = not found).
pub fn count_for(password: &str) -> Result<u64, String> {
    let h = sha1_hex(password);
    let range = fetch_range(&agent(), &h[..5])?;
    Ok(range.get(&h[5..]).copied().unwrap_or(0))
}

/// Result of the last full check, kept only while the vault is unlocked.
#[derive(Default, Clone)]
pub struct BreachResults {
    pub checked_at: u64,
    /// entry id -> (SHA-1 of the password that was checked, breach count)
    pub entries: HashMap<String, (Zeroizing<String>, u64)>,
}

#[derive(Serialize, Clone)]
pub struct BreachedEntry {
    pub id: String,
    pub count: u64,
}

#[derive(Serialize, Clone)]
pub struct BreachStatus {
    pub enabled: bool,
    pub checked_at: Option<u64>,
    pub breached: Vec<BreachedEntry>,
}

/// SHA-1 of every stored, non-empty password, by entry id.
pub fn current_hashes(s: &Session) -> duoverrou_core::Result<Vec<(String, Zeroizing<String>)>> {
    let mut out = Vec::new();
    for e in s.list_entries()? {
        let full = s.get_entry(&e.id)?;
        if !full.data.password.is_empty() {
            out.push((e.id.clone(), sha1_hex(&full.data.password)));
        }
    }
    Ok(out)
}

/// Entries whose *current* password matched a breach in the last check.
/// A password changed since then no longer counts (it gets checked again).
pub fn breached_now(results: &BreachResults, current: &[(String, Zeroizing<String>)]) -> Vec<BreachedEntry> {
    current
        .iter()
        .filter_map(|(id, h)| {
            let (checked, n) = results.entries.get(id)?;
            (*n > 0 && checked.as_str() == h.as_str()).then(|| BreachedEntry { id: id.clone(), count: *n })
        })
        .collect()
}

/// Check every stored password. The session lock is held only while reading
/// hashes, never during network calls.
pub fn check_all(sh: &Shared) -> Result<BreachStatus, String> {
    let hashes = {
        let g = sh.lock_inner();
        if !g.settings.breach_check {
            return Err("The leak check is turned off. Turn it on in Settings first.".into());
        }
        let s = g.session.as_ref().ok_or("The vault is locked.")?;
        current_hashes(s).map_err(|e| e.to_string())?
    };
    let prefixes: HashSet<String> = hashes.iter().map(|(_, h)| h[..5].to_string()).collect();
    let agent = agent();
    let mut ranges: HashMap<String, HashMap<String, u64>> = HashMap::new();
    for p in prefixes {
        let r = fetch_range(&agent, &p)?;
        ranges.insert(p, r);
    }
    let mut results = BreachResults { checked_at: duoverrou_core::vault::now(), entries: HashMap::new() };
    for (id, h) in &hashes {
        let n = ranges.get(&h[..5]).and_then(|r| r.get(&h[5..])).copied().unwrap_or(0);
        results.entries.insert(id.clone(), (h.clone(), n));
    }
    let breached = breached_now(&results, &hashes);
    let checked_at = results.checked_at;
    let mut g = sh.lock_inner();
    if g.session.is_none() {
        return Err("The vault is locked.".into());
    }
    g.breaches = Some(results);
    Ok(BreachStatus { enabled: true, checked_at: Some(checked_at), breached })
}

/// Breached entries for the open vault, from the last check (no network).
pub fn status(sh: &Shared) -> Result<BreachStatus, String> {
    let g = sh.lock_inner();
    let enabled = g.settings.breach_check;
    let s = g.session.as_ref().ok_or("The vault is locked.")?;
    let Some(results) = g.breaches.as_ref() else {
        return Ok(BreachStatus { enabled, checked_at: None, breached: Vec::new() });
    };
    let current = current_hashes(s).map_err(|e| e.to_string())?;
    Ok(BreachStatus { enabled, checked_at: Some(results.checked_at), breached: breached_now(results, &current) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_the_published_example() {
        // SHA-1("password") from the service's documentation.
        assert_eq!(sha1_hex("password").as_str(), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn range_parsing_ignores_padding_and_junk() {
        let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n\
                    0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n\
                    garbage\r\nABC:12\r\n";
        let r = parse_range(body);
        assert_eq!(r.len(), 1);
        assert_eq!(r["1E4C9B93F3F0682250B6CF8331B7EE68FD8"], 3861493);
    }

    #[test]
    fn changed_password_no_longer_counts_as_breached() {
        let mut res = BreachResults::default();
        res.entries.insert("a".into(), (sha1_hex("password"), 10));
        res.entries.insert("b".into(), (sha1_hex("unique-synthetic"), 0));
        let now = vec![("a".to_string(), sha1_hex("password")), ("b".to_string(), sha1_hex("unique-synthetic"))];
        assert_eq!(breached_now(&res, &now).len(), 1);
        let changed = vec![("a".to_string(), sha1_hex("new-synthetic-Qw77")), ("b".to_string(), sha1_hex("unique-synthetic"))];
        assert!(breached_now(&res, &changed).is_empty());
    }

    /// Network test (run with `cargo test -- --ignored`): the textbook leaked
    /// password must be found; a fresh random one must not.
    #[test]
    #[ignore]
    fn live_lookup() {
        assert!(count_for("password").unwrap() > 1_000_000);
        let random = duoverrou_core::generator::generate_password(&Default::default()).to_string();
        assert_eq!(count_for(&random).unwrap(), 0);
    }
}
