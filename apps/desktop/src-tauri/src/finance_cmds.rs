//! Tauri commands for subscriptions, payments and payment methods.
//!
//! Every command needs an unlocked vault (checked here, in Rust, never in
//! the UI); writes go through the core's single write path. `today` comes
//! from the UI as the user's local calendar date (`YYYY-MM-DD`): billing
//! dates are calendar dates, and the date is only used for display
//! calculations (next renewal, reminders), never for a security decision.

use std::time::Instant;

use serde::Serialize;
use tauri::State;

use duoverrou_core::calendar::{Date, Interval};
use duoverrou_core::finance::{
    annual_equivalent, monthly_equivalent, totals_by_currency, Payment, PaymentInput, PaymentMethod, PaymentMethodInput, PaymentStatus,
    Subscription, SubscriptionInput, SubscriptionStatus,
};
use duoverrou_core::money::Money;
use duoverrou_core::{Session, VaultError};

use crate::state::Shared;

type R<T> = Result<T, String>;

fn with_session<T>(sh: &Shared, f: impl FnOnce(&mut Session) -> Result<T, VaultError>) -> R<T> {
    let mut g = sh.lock_inner();
    g.last_activity = Instant::now();
    let s = g.session.as_mut().ok_or_else(|| "LOCKED".to_string())?;
    f(s).map_err(|e| e.to_string())
}

fn day(s: &str) -> R<Date> {
    Date::parse(s).map_err(|e| e.to_string())
}

fn opt_id(id: Option<String>) -> Option<String> {
    id.filter(|s| !s.trim().is_empty())
}

/// Upcoming events are looked at this far ahead.
const HORIZON_DAYS: i64 = 30;
const TRIAL_WARNING_DAYS: i64 = 14;
const CARD_WARNING_DAYS: i64 = 60;

// ------------------------------------------------------------------ amounts

/// Exact parsing of a typed amount ("9,99") for a currency. Refuses more
/// decimals than the currency has instead of rounding.
#[tauri::command]
pub fn parse_amount(text: String, currency: String) -> R<Money> {
    Money::parse(&text, &currency).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ subscriptions

#[derive(Serialize)]
pub struct SubscriptionView {
    #[serde(flatten)]
    sub: Subscription,
    next_due: Option<Date>,
    /// Price and interval in force today (`sub.price` is the latest
    /// recorded one, which may only apply later).
    current_price: Money,
    current_interval: Interval,
    /// Price that applies on `next_due`.
    next_due_price: Option<Money>,
    monthly: Money,
    annual: Money,
    billing: bool,
}

/// Next due date, or None if it cannot be computed (dates at the very end
/// of the supported range): one odd plan never hides the others.
fn next_due(sub: &Subscription, today: Date) -> Option<Date> {
    sub.next_due(today).ok().flatten()
}

fn view(sub: Subscription, today: Date) -> SubscriptionView {
    // Costs use the price in force today: a change dated in the future
    // does not count until it takes effect.
    let (price, interval) = sub.price_on(today);
    let next = next_due(&sub, today);
    SubscriptionView {
        next_due: next,
        next_due_price: next.map(|d| sub.price_on(d).0),
        monthly: monthly_equivalent(&price, &interval),
        annual: annual_equivalent(&price, &interval),
        current_price: price,
        current_interval: interval,
        billing: sub.is_billing(),
        sub,
    }
}

#[tauri::command]
pub fn list_subscriptions(state: State<'_, Shared>, today: String) -> R<Vec<SubscriptionView>> {
    let today = day(&today)?;
    let subs = with_session(&state, |s| s.list_subscriptions())?;
    Ok(subs.into_iter().map(|s| view(s, today)).collect())
}

#[tauri::command]
pub fn save_subscription(state: State<'_, Shared>, id: Option<String>, input: SubscriptionInput, today: String) -> R<String> {
    let today = day(&today)?;
    with_session(&state, |s| s.save_subscription(opt_id(id).as_deref(), &input, today))
}

#[tauri::command]
pub fn delete_subscription(state: State<'_, Shared>, id: String) -> R<()> {
    with_session(&state, |s| s.delete_subscription(&id))
}

// ------------------------------------------------------------------ payments

#[tauri::command]
pub fn list_payments(state: State<'_, Shared>) -> R<Vec<Payment>> {
    with_session(&state, |s| s.list_payments())
}

#[tauri::command]
pub fn save_payment(state: State<'_, Shared>, id: Option<String>, input: PaymentInput) -> R<String> {
    with_session(&state, |s| s.save_payment(opt_id(id).as_deref(), &input))
}

#[tauri::command]
pub fn delete_payment(state: State<'_, Shared>, id: String) -> R<()> {
    with_session(&state, |s| s.delete_payment(&id))
}

// ------------------------------------------------------------------ payment methods

#[tauri::command]
pub fn list_payment_methods(state: State<'_, Shared>) -> R<Vec<PaymentMethod>> {
    with_session(&state, |s| s.list_payment_methods())
}

#[tauri::command]
pub fn save_payment_method(state: State<'_, Shared>, id: Option<String>, input: PaymentMethodInput) -> R<String> {
    with_session(&state, |s| s.save_payment_method(opt_id(id).as_deref(), &input))
}

#[tauri::command]
pub fn delete_payment_method(state: State<'_, Shared>, id: String) -> R<()> {
    with_session(&state, |s| s.delete_payment_method(&id))
}

// ------------------------------------------------------------------ overview

#[derive(Serialize)]
pub struct Upcoming {
    id: String,
    name: String,
    date: Date,
    amount: Money,
}

#[derive(Serialize)]
pub struct FinanceOverview {
    /// Per currency; amounts in different currencies are never added.
    monthly_total: Vec<Money>,
    annual_total: Vec<Money>,
    active_count: usize,
    trial_count: usize,
    cancelled_count: usize,
    /// Renewals due within the next 30 days, soonest first.
    upcoming: Vec<Upcoming>,
    /// Trials ending within 14 days.
    trials_ending: Vec<Upcoming>,
    /// Subscriptions whose last payment failed.
    payment_failed: Vec<String>,
    /// Expected payments whose date has passed: they still need the user to
    /// confirm paid / failed (never assumed paid).
    awaiting_confirmation: Vec<String>,
    failed_payments: Vec<String>,
    /// Payment methods expired or expiring within 60 days (ids).
    cards_expiring: Vec<String>,
}

#[tauri::command]
pub fn finance_overview(state: State<'_, Shared>, today: String) -> R<FinanceOverview> {
    let today = day(&today)?;
    let (subs, payments, methods) = with_session(&state, |s| Ok((s.list_subscriptions()?, s.list_payments()?, s.list_payment_methods()?)))?;
    let billing: Vec<&Subscription> = subs.iter().filter(|s| s.is_billing()).collect();
    let mut upcoming = Vec::new();
    for s in &subs {
        if let Some(d) = next_due(s, today) {
            if d.to_days() - today.to_days() <= HORIZON_DAYS {
                let amount = match (&s.trial, s.status) {
                    (Some(t), SubscriptionStatus::Trial) => t.expected_price.clone().unwrap_or_else(|| s.price_on(d).0),
                    // The price that will apply on that date.
                    _ => s.price_on(d).0,
                };
                upcoming.push(Upcoming { id: s.id.clone(), name: s.name.clone(), date: d, amount });
            }
        }
    }
    upcoming.sort_by_key(|u| u.date);
    let trials_ending = subs
        .iter()
        .filter(|s| s.status == SubscriptionStatus::Trial)
        .filter_map(|s| s.trial.as_ref().filter(|t| !t.cancelled).map(|t| (s, t)))
        .filter(|(_, t)| (0..=TRIAL_WARNING_DAYS).contains(&(t.end.to_days() - today.to_days())))
        .map(|(s, t)| Upcoming { id: s.id.clone(), name: s.name.clone(), date: t.end, amount: t.expected_price.clone().unwrap_or_else(|| s.price_on(t.end).0) })
        .collect();
    Ok(FinanceOverview {
        monthly_total: totals_by_currency(billing.iter().map(|s| {
            let (p, i) = s.price_on(today);
            monthly_equivalent(&p, &i)
        })),
        annual_total: totals_by_currency(billing.iter().map(|s| {
            let (p, i) = s.price_on(today);
            annual_equivalent(&p, &i)
        })),
        active_count: subs.iter().filter(|s| s.status == SubscriptionStatus::Active).count(),
        // A trial the user cancelled is no longer counted as running.
        trial_count: subs.iter().filter(|s| s.status == SubscriptionStatus::Trial && !s.trial.as_ref().is_some_and(|t| t.cancelled)).count(),
        cancelled_count: subs.iter().filter(|s| s.status == SubscriptionStatus::Cancelled).count(),
        upcoming,
        trials_ending,
        payment_failed: subs.iter().filter(|s| s.status == SubscriptionStatus::PaymentFailed).map(|s| s.id.clone()).collect(),
        awaiting_confirmation: payments
            .iter()
            .filter(|p| p.status == PaymentStatus::Expected && p.expected_date.is_some_and(|d| d < today))
            .map(|p| p.id.clone())
            .collect(),
        failed_payments: payments.iter().filter(|p| p.status == PaymentStatus::Failed).map(|p| p.id.clone()).collect(),
        cards_expiring: methods.iter().filter(|m| m.expires_within(today, CARD_WARNING_DAYS)).map(|m| m.id.clone()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_finance_read_and_write_is_refused_while_locked() {
        // Nothing is created on disk: settings fall back to defaults.
        let sh = Shared::new(std::env::temp_dir().join(format!("duoverrou-finance-locked-{}", std::process::id())));
        let today = Date::parse("2026-03-10").unwrap();
        assert_eq!(with_session(&sh, |s| s.list_subscriptions()).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.list_payments()).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.list_payment_methods()).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.save_subscription(None, &SubscriptionInput::default(), today)).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.save_payment(None, &PaymentInput::default())).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.save_payment_method(None, &PaymentMethodInput::default())).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.delete_subscription(&"ab".repeat(16))).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.delete_payment(&"ab".repeat(16))).err().as_deref(), Some("LOCKED"));
        assert_eq!(with_session(&sh, |s| s.delete_payment_method(&"ab".repeat(16))).err().as_deref(), Some("LOCKED"));
    }
}
