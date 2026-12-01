//! Subscriptions, payments, payment methods as tagged vault records, and the
//! lazy format v2 upgrade (architecture decision D1). Synthetic data only.

use rusqlite::{params, Connection};

use super::*;
use crate::calendar::{Date, Interval, IntervalUnit};
use crate::error::VaultError;
use crate::finance::*;
use crate::format::{FORMAT_VERSION, FORMAT_VERSION_V2};
use crate::keyfile::KeyFile;
use crate::money::Money;
use crate::vault::LockedVault;

fn today() -> Date {
    Date::parse("2026-03-10").unwrap()
}

fn eur(minor: i64) -> Money {
    Money::new(minor, "EUR").unwrap()
}

fn sub_input(name: &str) -> SubscriptionInput {
    SubscriptionInput {
        name: name.into(),
        price: Some(eur(999)),
        interval: Some(Interval { unit: IntervalUnit::Month, count: 1 }),
        anchor_date: Some(Date::parse("2026-01-31").unwrap()),
        ..Default::default()
    }
}

fn version(env: &Env) -> u32 {
    LockedVault::open(&env.vault).unwrap().header().version
}

fn reopen(env: &Env, vid: &[u8; 16]) -> Session {
    LockedVault::open(&env.vault).unwrap().unlock_with_usb(&KeyFile::path_for(&env.usb1, vid), PW).unwrap()
}

#[test]
fn vault_stays_v1_until_a_v2_feature_is_used() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let id = s.add_entry(sample_entry("Synthetic Mail", SECRET)).unwrap();
    s.update_entry(&id, sample_entry("Synthetic Mail", "SYNTHETIC-new-Qw77")).unwrap();
    drop(s);
    assert_eq!(version(&env), FORMAT_VERSION, "ordinary use keeps v1 (older builds still open it)");

    let mut s = reopen(&env, &vid);
    s.save_subscription(None, &sub_input("Synthetic Stream"), today()).unwrap();
    drop(s);
    assert_eq!(version(&env), FORMAT_VERSION_V2);
    let s = reopen(&env, &vid);
    assert_eq!(s.list_subscriptions().unwrap().len(), 1);
    assert_eq!(s.list_entries().unwrap().len(), 1, "subscriptions are not listed as logins");
    assert_eq!(s.info().unwrap().entry_count, 1);
}

#[test]
fn new_login_fields_also_mark_v2_and_round_trip() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let mut e = sample_entry("Synthetic Work", SECRET);
    e.display_name = "Work".into();
    e.tags = vec!["synthetic".into()];
    e.favourite = true;
    e.url = "https://accounts.example.test/login".into();
    let id = s.add_entry(e).unwrap();
    drop(s);
    assert_eq!(version(&env), FORMAT_VERSION_V2);
    let s = reopen(&env, &vid);
    let got = s.get_entry(&id).unwrap();
    assert_eq!((got.data.display_name.as_str(), got.data.favourite, got.data.tags.len()), ("Work", true, 1));
    let summary = s.list_entries().unwrap().remove(0);
    assert!(summary.favourite && summary.display_name == "Work");
}

#[test]
fn a_future_format_version_is_refused() {
    let env = Env::new();
    let (s, _) = create(&env);
    drop(s);
    let c = Connection::open(&env.vault).unwrap();
    let raw: Vec<u8> = c.query_row("SELECT v FROM meta WHERE k='header'", [], |r| r.get(0)).unwrap();
    let mut h: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    h["version"] = serde_json::json!(3);
    c.execute("UPDATE meta SET v=?1 WHERE k='header'", params![serde_json::to_vec(&h).unwrap()]).unwrap();
    drop(c);
    assert!(matches!(LockedVault::open(&env.vault), Err(VaultError::UnsupportedFormat)));
}

#[test]
fn record_kinds_cannot_be_confused() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let login = s.add_entry(sample_entry("Synthetic Shop", SECRET)).unwrap();
    let sub = s.save_subscription(None, &sub_input("Synthetic Stream"), today()).unwrap();
    assert!(matches!(s.get_entry(&sub), Err(VaultError::NotFound)), "a subscription is not a login");
    assert!(matches!(s.delete_entry(&sub), Err(VaultError::NotFound)));
    assert!(matches!(s.get_subscription(&login), Err(VaultError::NotFound)));
    assert!(matches!(s.delete_subscription(&login), Err(VaultError::NotFound)));
    assert!(s.get_payment(&sub).is_err());
    assert!(s.save_payment_method(Some(&sub), &PaymentMethodInput { method_type: Some(MethodKind::Paypal), nickname: "x".into(), ..Default::default() }).is_err());
    // Both still intact.
    assert_eq!(s.get_entry(&login).unwrap().data.password, SECRET);
    assert_eq!(s.get_subscription(&sub).unwrap().name, "Synthetic Stream");
}

#[test]
fn finance_records_survive_key_rotation_and_stay_encrypted() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let vid = s.vault_id();
    let card = s
        .save_payment_method(None, &PaymentMethodInput {
            method_type: Some(MethodKind::CreditCard),
            nickname: "Synthetic Visa".into(),
            brand: "Visa".into(),
            last4: Some("1111".into()),
            exp_month: Some(12),
            exp_year: Some(2030),
            ..Default::default()
        })
        .unwrap();
    let mut input = sub_input("Synthetic Cloud Storage");
    input.payment_method_id = Some(card.clone());
    let sub = s.save_subscription(None, &input, today()).unwrap();
    s.save_payment(None, &PaymentInput {
        subscription_id: Some(sub.clone()),
        amount: Some(eur(999)),
        expected_date: Some(Date::parse("2026-03-31").unwrap()),
        ..Default::default()
    })
    .unwrap();
    s.rotate_recovery_code(PW).unwrap(); // new vault key, every record re-encrypted
    drop(s);

    let raw = std::fs::read(&env.vault).unwrap();
    for needle in ["Synthetic Cloud Storage", "Synthetic Visa", "1111", "subscription"] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle.as_bytes()), "'{needle}' must not appear in clear");
    }
    let s = reopen(&env, &vid);
    assert_eq!(s.get_subscription(&sub).unwrap().payment_method_id.as_deref(), Some(card.as_str()));
    assert_eq!(s.list_payments().unwrap()[0].status, PaymentStatus::Expected);
    assert_eq!(s.list_payment_methods().unwrap()[0].last4.as_deref(), Some("1111"));
}

#[test]
fn links_are_checked_and_never_left_dangling() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let mut input = sub_input("Synthetic Music");
    input.payment_method_id = Some("00112233445566778899aabbccddeeff".into());
    assert!(s.save_subscription(None, &input, today()).is_err(), "unknown payment method refused");

    let card = s.save_payment_method(None, &PaymentMethodInput { method_type: Some(MethodKind::DebitCard), nickname: "Synthetic Debit".into(), ..Default::default() }).unwrap();
    input.payment_method_id = Some(card.clone());
    let sub = s.save_subscription(None, &input, today()).unwrap();
    assert!(s.delete_payment_method(&card).is_err(), "still used by a subscription");
    s.delete_subscription(&sub).unwrap();
    s.delete_payment_method(&card).unwrap();
}

#[test]
fn price_change_through_the_vault_keeps_history() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let id = s.save_subscription(None, &sub_input("Synthetic Video"), today()).unwrap();
    let mut changed = sub_input("Synthetic Video");
    changed.price = Some(eur(1299));
    changed.change_effective_date = Some(Date::parse("2026-04-30").unwrap());
    s.save_subscription(Some(&id), &changed, today()).unwrap();
    let got = s.get_subscription(&id).unwrap();
    let prices: Vec<i64> = got.price_history.iter().map(|p| p.price.minor).collect();
    assert_eq!(prices, vec![999, 1299]);
    assert_eq!(annual_equivalent(&got.price, &got.interval), eur(15_588));
    assert_eq!(got.next_due(today()).unwrap().unwrap().to_string(), "2026-03-31", "month-end anchor kept");
}

#[test]
fn locked_vault_exposes_nothing() {
    // A locked vault is a LockedVault: it has no API for records at all.
    // The finance data is only reachable through an unlocked Session,
    // which requires the USB key + passphrase or the recovery code.
    let env = Env::new();
    let (mut s, _) = create(&env);
    s.save_subscription(None, &sub_input("Synthetic Secret Plan"), today()).unwrap();
    drop(s);
    let lv = LockedVault::open(&env.vault).unwrap();
    assert!(lv.unlock_with_usb(&KeyFile::path_for(&env.usb1, &lv.vault_id()), "wrong synthetic passphrase").is_err());
}

#[test]
fn deleting_a_subscription_unlinks_payments_and_accounts_in_one_commit() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let sub = s.save_subscription(None, &sub_input("Synthetic Linked"), today()).unwrap();
    let pay = s
        .save_payment(None, &PaymentInput { subscription_id: Some(sub.clone()), amount: Some(eur(999)), expected_date: Some(today()), ..Default::default() })
        .unwrap();
    let mut e = sample_entry("Synthetic Account", SECRET);
    e.subscription_id = Some(sub.to_uppercase());
    let login = s.add_entry(e).unwrap();
    assert_eq!(s.get_entry(&login).unwrap().data.subscription_id.as_deref(), Some(sub.as_str()), "stored normalised");

    s.delete_subscription(&sub).unwrap();
    assert!(s.get_subscription(&sub).is_err());
    let p = s.get_payment(&pay).unwrap();
    assert_eq!(p.subscription_id, None);
    assert_eq!(p.service, "Synthetic Linked", "payment history stays identifiable");
    assert_eq!(s.get_entry(&login).unwrap().data.subscription_id, None);
}

#[test]
fn deleting_an_account_keeps_its_subscription() {
    // The link is stored on the account only (one source of truth).
    let env = Env::new();
    let (mut s, _) = create(&env);
    let sub = s.save_subscription(None, &sub_input("Synthetic With Account"), today()).unwrap();
    let mut e = sample_entry("Synthetic Account", SECRET);
    e.subscription_id = Some(sub.clone());
    let login = s.add_entry(e).unwrap();
    s.delete_entry(&login).unwrap();
    assert!(s.get_entry(&login).is_err());
    assert_eq!(s.get_subscription(&sub).unwrap().name, "Synthetic With Account");
    assert!(s.delete_entry(&sub).is_err(), "a subscription is not deleted through the login API");
}

#[test]
fn a_scheduled_price_change_can_be_withdrawn() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let id = s.save_subscription(None, &sub_input("Synthetic Revert"), today()).unwrap();
    let mut up = sub_input("Synthetic Revert");
    up.price = Some(eur(1299));
    up.change_effective_date = Some(Date::parse("2027-03-01").unwrap());
    s.save_subscription(Some(&id), &up, today()).unwrap();
    // Changed my mind: back to the old price, from today.
    let mut back = sub_input("Synthetic Revert");
    back.change_effective_date = Some(today());
    s.save_subscription(Some(&id), &back, today()).unwrap();
    let got = s.get_subscription(&id).unwrap();
    assert_eq!(got.price_history.len(), 1, "pending change withdrawn, nothing duplicated");
    assert_eq!(got.price_on(Date::parse("2027-06-01").unwrap()).0, eur(999), "the old price stays in force");
    assert_eq!(got.price, eur(999));

    // A later change replaces a pending one that would apply after it.
    up.change_effective_date = Some(Date::parse("2027-03-01").unwrap());
    s.save_subscription(Some(&id), &up, today()).unwrap();
    let mut sooner = sub_input("Synthetic Revert");
    sooner.price = Some(eur(1199));
    sooner.change_effective_date = Some(Date::parse("2027-01-01").unwrap());
    s.save_subscription(Some(&id), &sooner, today()).unwrap();
    let got = s.get_subscription(&id).unwrap();
    assert_eq!(got.price_on(Date::parse("2027-06-01").unwrap()).0, eur(1199));
    let prices: Vec<i64> = got.price_history.iter().map(|p| p.price.minor).collect();
    assert_eq!(prices, vec![999, 1199]);
}

#[test]
fn refunds_are_always_negative() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let refund = |minor| PaymentInput { service: "Synthetic".into(), amount: Some(eur(minor)), paid_date: Some(today()), status: Some(PaymentStatus::Refunded), ..Default::default() };
    assert!(s.save_payment(None, &refund(500)).is_err());
    assert!(s.save_payment(None, &refund(-500)).is_ok());
}

#[test]
fn login_fields_are_validated_by_the_core() {
    let env = Env::new();
    let (mut s, _) = create(&env);
    let bad = |f: &dyn Fn(&mut crate::entry::EntryInput)| {
        let mut e = sample_entry("Synthetic", SECRET);
        f(&mut e);
        e
    };
    assert!(s.add_entry(bad(&|e| e.subscription_id = Some("not-an-id".into()))).is_err());
    assert!(s.add_entry(bad(&|e| e.subscription_id = Some("00112233445566778899aabbccddeeff".into()))).is_err(), "must exist");
    assert!(s.add_entry(bad(&|e| e.tags = vec!["x".repeat(65)])).is_err());
    assert!(s.add_entry(bad(&|e| e.tags = (0..51).map(|i| format!("t{i}")).collect())).is_err());
    assert!(s.add_entry(bad(&|e| e.display_name = "x".repeat(201))).is_err());
    assert!(s.add_entry(bad(&|e| e.url = "x".repeat(2001))).is_err());
    let rd = |d: &str, at: u64| crate::entry::RelatedDomain { domain: d.into(), approved_at: at };
    assert!(s.add_entry(bad(&|e| e.related_domains = vec![rd("not a host", 1)])).is_err());

    // Normalised; approval time comes from the core, not the caller.
    let before = crate::vault::now();
    let id = s
        .add_entry(bad(&|e| {
            e.tags = vec![" a ".into(), "A".into(), "".into()];
            e.related_domains = vec![rd(" ID.Example.TEST. ", 7), rd("id.example.test", 8)];
        }))
        .unwrap();
    let got = s.get_entry(&id).unwrap();
    assert_eq!(got.data.tags, vec!["a".to_string()]);
    assert_eq!(got.data.related_domains.len(), 1);
    assert_eq!(got.data.related_domains[0].domain, "id.example.test");
    let approved = got.data.related_domains[0].approved_at;
    assert!(approved >= before, "caller-supplied approval time ignored");
    // On update the stored approval time is kept, whatever the caller sends.
    let mut upd = got.data.clone();
    upd.related_domains[0].approved_at = 1;
    s.update_entry(&id, upd).unwrap();
    assert_eq!(s.get_entry(&id).unwrap().data.related_domains[0].approved_at, approved);
}

#[test]
fn browser_pairings_live_in_the_vault_and_can_be_revoked() {
    use crate::native::{new_pairing_secret, x25519_public, Channel, Side};
    let env = Env::new();
    let (mut s, _) = create(&env);
    let ext_secret = new_pairing_secret();
    let ext_pub = x25519_public(&ext_secret);
    let desk_secret = new_pairing_secret();
    let id = s.pair_browser("Synthetic Chrome\u{7}", &ext_pub, &desk_secret).unwrap();
    let list = s.browser_pairings().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Synthetic Chrome", "control characters dropped");
    // Both sides derive the same channel from what the vault kept.
    let (k, e) = s.pairing_keys(&id).unwrap();
    assert_eq!(e, ext_pub);
    let n = [7u8; 32];
    let mut desk = Channel::derive(Side::Desktop, &k, &ext_pub, &n, &n).unwrap();
    let mut ext = Channel::derive(Side::Extension, &ext_secret, &x25519_public(&desk_secret), &n, &n).unwrap();
    let (c, m) = ext.seal(b"ping").unwrap();
    assert_eq!(desk.open(c, &m).unwrap().as_slice(), b"ping");
    // Pairings are not logins and never show up as accounts.
    assert!(s.list_entries().unwrap().is_empty());
    s.revoke_pairing(&id).unwrap();
    assert!(s.pairing_keys(&id).is_err());
    assert!(s.pair_browser("x", &[0u8; 32], &desk_secret).is_err(), "degenerate key refused");
}

#[test]
fn accounts_for_a_site_use_strict_matching() {
    use crate::domains::MatchKind::*;
    let env = Env::new();
    let (mut s, _) = create(&env);
    for (title, domain, label) in [
        ("Synthetic Work", "accounts.example.com", "Work"),
        ("Synthetic Home", "accounts.example.com", ""),
        ("Synthetic Other", "www.example.com", ""),
        ("Synthetic Phish Target", "example.com.evil.com", ""),
    ] {
        let mut e = sample_entry(title, SECRET);
        e.domain = domain.into();
        e.display_name = label.into();
        s.add_entry(e).unwrap();
    }
    let got = s.accounts_for_site("accounts.example.com").unwrap();
    let kinds: Vec<_> = got.iter().map(|x| (x.title.as_str(), x.kind)).collect();
    assert_eq!(kinds, vec![("Synthetic Home", Exact), ("Synthetic Work", Exact), ("Synthetic Other", SameSite)]);
    // Hosts whose suffix is not in the public-suffix list (.test) never get same-site suggestions.
    assert!(s.accounts_for_site("www.example.test").unwrap().iter().all(|x| x.kind != SameSite));
    // On the attacker's site only the account actually stored for it relates, and never as fillable.
    let evil = s.accounts_for_site("login.evil.com").unwrap();
    assert_eq!(evil.iter().map(|x| (x.title.as_str(), x.kind)).collect::<Vec<_>>(), vec![("Synthetic Phish Target", SameSite)]);
    assert!(evil.iter().all(|x| !x.kind.fillable()));
}
