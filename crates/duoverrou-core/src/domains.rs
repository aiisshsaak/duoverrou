//! Which saved accounts belong to a website (Phase 1 §5, decision D2).
//!
//! The browser extension only ever sends the page's origin, taken from the
//! browser (never from page content). Everything is decided here, in Rust:
//!
//! - the origin must be `https` (plain `http` only for `localhost` /
//!   `127.0.0.1`, and only when the caller allows it, i.e. development);
//! - host names are compared in their IDNA ASCII form, so a look-alike made
//!   of other scripts (`раypal.com`) never equals the real name;
//! - **exact host** (or a related host the user approved) → offered and
//!   fillable;
//! - **same registrable domain** (`login.example.com` vs `www.example.com`,
//!   via the public-suffix list) → only *suggested*; never filled until the
//!   user approves the link;
//! - anything else (`example.com.evil.com`, `fakeexample.com`,
//!   `example-login.com`, different public suffix) → no match.

use crate::entry::RelatedDomain;
use crate::error::{Result, VaultError};

/// A web origin as the browser reported it, normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    /// Lower-case IDNA ASCII host, no trailing dot.
    pub host: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Same host as the account's domain: may be offered and filled.
    Exact,
    /// A host the user explicitly linked to the account: may be filled.
    Related,
    /// Same registrable domain only: shown as a suggestion, never filled
    /// until the user approves the link.
    SameSite,
}

impl MatchKind {
    pub fn fillable(self) -> bool {
        matches!(self, MatchKind::Exact | MatchKind::Related)
    }
}

const BAD_ORIGIN: VaultError = VaultError::PolicyViolation("this page's address is not supported");

/// Normalise a host name: trim, drop one trailing dot, IDNA to ASCII
/// (lower case, punycode), and refuse anything that is not a plain host
/// (spaces, `@`, `/`, ports, empty labels, IP literals other than 127.0.0.1).
pub fn normalize_host(input: &str) -> Result<String> {
    let s = input.trim();
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 || s.contains(['/', '\\', '@', ':', ' ', '?', '#', '%']) {
        return Err(BAD_ORIGIN);
    }
    let ascii = idna::domain_to_ascii_strict(s).map_err(|_| BAD_ORIGIN)?;
    if ascii.is_empty() || ascii.split('.').any(|l| l.is_empty() || l.len() > 63) {
        return Err(BAD_ORIGIN);
    }
    Ok(ascii)
}

/// Parse `scheme://host[:port]` as given by the browser (`sender.origin` or
/// the origin of `tab.url`). Paths, credentials and queries are refused, not
/// ignored, so nothing page-controlled can sneak in.
pub fn parse_origin(origin: &str, allow_local_http: bool) -> Result<Origin> {
    let (scheme, rest) = origin.split_once("://").ok_or(BAD_ORIGIN)?;
    let scheme = scheme.to_ascii_lowercase();
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '@', '?', '#', '\\']) || rest.starts_with('[') {
        return Err(BAD_ORIGIN);
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p.parse::<u16>().map_err(|_| BAD_ORIGIN)?)),
        None => (rest, None),
    };
    let host = normalize_host(host)?;
    let local = host == "localhost" || host == "127.0.0.1";
    match scheme.as_str() {
        "https" => {}
        "http" if allow_local_http && local => {}
        _ => return Err(VaultError::PolicyViolation("DuoVerrou only fills on secure (https) pages")),
    }
    if !local && host.parse::<std::net::IpAddr>().is_ok() {
        return Err(BAD_ORIGIN);
    }
    Ok(Origin { scheme, host, port })
}

/// Registrable domain ("eTLD+1") of an ASCII host, from the built-in
/// public-suffix list. `None` for a bare public suffix (`co.uk`) or a host
/// the list does not know.
pub fn registrable_domain(host: &str) -> Option<String> {
    let d = psl::domain_str(host)?;
    // The list must recognise the suffix; an unknown TLD's "domain" is not trusted.
    let suffix = psl::suffix(host.as_bytes())?;
    if !suffix.is_known() {
        return None;
    }
    Some(d.to_string())
}

/// How an account (stored domain + user-approved related hosts) relates to
/// the page's host. Stored values are normalised the same way first.
pub fn match_account(stored_domain: &str, related: &[RelatedDomain], page_host: &str) -> Option<MatchKind> {
    let Ok(stored) = normalize_host(stored_domain) else { return None };
    if stored == page_host {
        return Some(MatchKind::Exact);
    }
    if related.iter().any(|r| normalize_host(&r.domain).is_ok_and(|d| d == page_host)) {
        return Some(MatchKind::Related);
    }
    match (registrable_domain(&stored), registrable_domain(page_host)) {
        (Some(a), Some(b)) if a == b => Some(MatchKind::SameSite),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(o: &str) -> String {
        parse_origin(o, false).unwrap().host
    }

    #[test]
    fn origins_are_strict() {
        assert_eq!(host("https://Accounts.Example.com"), "accounts.example.com");
        assert_eq!(host("https://example.com:8443/"), "example.com");
        assert_eq!(host("https://bücher.example"), "xn--bcher-kva.example");
        for bad in [
            "http://example.com",
            "ftp://example.com",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://192.168.1.10",
            "https://[::1]",
            "chrome-extension://abc",
            "https://",
            "example.com",
            "https://exa mple.com",
        ] {
            assert!(parse_origin(bad, false).is_err(), "{bad} must be refused");
        }
        assert!(parse_origin("http://localhost:5173", false).is_err());
        assert!(parse_origin("http://localhost:5173", true).is_ok(), "dev only");
        assert!(parse_origin("http://example.com", true).is_err(), "plain http never, except localhost");
    }

    #[test]
    fn phishing_look_alikes_never_match() {
        let none: &[RelatedDomain] = &[];
        for page in [
            "example.com.evil.com",
            "fakeexample.com",
            "example-login.com",
            "example.co",
            "example.com.co",
            "examp1e.com",
            "xn--exmple-cua.com", // exämple.com
        ] {
            assert_eq!(match_account("example.com", none, page), None, "{page}");
        }
        // Cyrillic "а" in "pаypal.com" is a different name once in ASCII form.
        let lookalike = host("https://p\u{430}ypal.com");
        assert_ne!(lookalike, "paypal.com");
        assert_eq!(match_account("paypal.com", none, &lookalike), None);
    }

    #[test]
    fn exact_related_and_same_site() {
        let related = vec![RelatedDomain { domain: "id.example.net".into(), approved_at: 1 }];
        assert_eq!(match_account("accounts.example.com", &related, "accounts.example.com"), Some(MatchKind::Exact));
        assert_eq!(match_account("Accounts.Example.com.", &related, "accounts.example.com"), Some(MatchKind::Exact));
        assert_eq!(match_account("accounts.example.com", &related, "id.example.net"), Some(MatchKind::Related));
        let same = match_account("accounts.example.com", &related, "www.example.com");
        assert_eq!(same, Some(MatchKind::SameSite));
        assert!(!same.unwrap().fillable(), "same site is only a suggestion");
        // Different customers of one hosting suffix are different sites.
        assert_eq!(match_account("alice.github.io", &[], "bob.github.io"), None);
        assert_eq!(match_account("shop.example.co.uk", &[], "www.example.co.uk"), Some(MatchKind::SameSite));
        assert_eq!(match_account("example.co.uk", &[], "other.co.uk"), None);
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("a.b.example.com").as_deref(), Some("example.com"));
        assert_eq!(registrable_domain("example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("localhost"), None);
    }
}
