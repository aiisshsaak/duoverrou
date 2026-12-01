//! Subscriptions, payments and payment methods (architecture decisions D1, D11).
//!
//! Each item is its own encrypted vault record with a `kind` tag, written
//! through the same single write path as passwords (`Session::commit`).
//! A subscription is a plan; a payment is one money movement; neither ever
//! changes status by itself (an expected payment is never marked paid just
//! because its date passed). Price and status changes are appended to a
//! history, never overwritten. Payment methods hold no full card number, no
//! CVV and no PIN: the types have no field for them, and free-text fields
//! that look like a full card number are refused.

use serde::{Deserialize, Serialize};

use crate::calendar::{Date, Interval, IntervalUnit};
use crate::error::{Result, VaultError};
use crate::money::{mul_div_round_half_even, Money};
use crate::vault::{now, Session};

pub const KIND_SUBSCRIPTION: &str = "subscription";
pub const KIND_PAYMENT: &str = "payment";
pub const KIND_PAYMENT_METHOD: &str = "payment_method";

const MAX_TEXT: usize = 200;
const MAX_NOTES: usize = 10_000;
const MAX_HISTORY: usize = 500;

// ------------------------------------------------------------------ types

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Active,
    Trial,
    Paused,
    Cancelled,
    Expired,
    PaymentFailed,
}

/// Whether a free trial turns into a paid plan by itself. `Unknown` unless
/// the user knows: DuoVerrou never assumes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutoConvert {
    Yes,
    No,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trial {
    pub start: Option<Date>,
    pub end: Date,
    pub first_charge_date: Option<Date>,
    pub expected_price: Option<Money>,
    #[serde(default)]
    pub auto_converts: AutoConvert,
    /// Set when the user cancelled during the trial.
    #[serde(default)]
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceChange {
    pub price: Money,
    pub interval: Interval,
    pub effective_date: Date,
    pub recorded_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusChange {
    pub status: SubscriptionStatus,
    pub at: u64,
}

/// What the user (or a reviewed browser suggestion) provides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionInput {
    pub name: String,
    pub url: String,
    pub domain: String,
    pub category: String,
    pub description: String,
    pub price: Option<Money>,
    pub interval: Option<Interval>,
    /// First billing date; later renewals are computed from it.
    pub anchor_date: Option<Date>,
    pub start_date: Option<Date>,
    /// Manual override when the service's real next date differs.
    pub next_due_override: Option<Date>,
    pub trial: Option<Trial>,
    pub status: Option<SubscriptionStatus>,
    pub payment_method_id: Option<String>,
    pub cancel_url: String,
    pub notes: String,
    /// When a price/interval change takes effect (defaults to today).
    pub change_effective_date: Option<Date>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub domain: String,
    pub category: String,
    pub description: String,
    /// The latest recorded price (it may only take effect later: see
    /// `price_on` for the price in force on a given day).
    pub price: Money,
    pub interval: Interval,
    pub anchor_date: Date,
    pub start_date: Option<Date>,
    pub next_due_override: Option<Date>,
    pub trial: Option<Trial>,
    pub status: SubscriptionStatus,
    pub payment_method_id: Option<String>,
    // Which accounts belong to a subscription is recorded on the account
    // only (`EntryInput::subscription_id`): one source of truth, so the two
    // can never disagree. Older records' `login_id` field is ignored.
    pub cancel_url: String,
    pub notes: String,
    /// Every price the plan has had, oldest first (the last one is current).
    pub price_history: Vec<PriceChange>,
    pub status_history: Vec<StatusChange>,
    pub created_at: u64,
    pub modified_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Expected,
    Paid,
    Failed,
    Refunded,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PaymentSource {
    #[default]
    Manual,
    Browser,
    Csv,
    Bank,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PaymentInput {
    pub subscription_id: Option<String>,
    pub service: String,
    pub amount: Option<Money>,
    pub expected_date: Option<Date>,
    pub paid_date: Option<Date>,
    pub status: Option<PaymentStatus>,
    pub method_id: Option<String>,
    pub source: PaymentSource,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payment {
    pub id: String,
    pub subscription_id: Option<String>,
    pub service: String,
    pub amount: Money,
    pub expected_date: Option<Date>,
    pub paid_date: Option<Date>,
    pub status: PaymentStatus,
    pub method_id: Option<String>,
    pub source: PaymentSource,
    pub notes: String,
    pub created_at: u64,
    pub modified_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodKind {
    CreditCard,
    DebitCard,
    Paypal,
    BankTransfer,
    Other,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PaymentMethodInput {
    pub method_type: Option<MethodKind>,
    pub nickname: String,
    pub brand: String,
    /// Exactly 4 digits, cards only.
    pub last4: Option<String>,
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub holder: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentMethod {
    pub id: String,
    pub method_type: MethodKind,
    pub nickname: String,
    pub brand: String,
    pub last4: Option<String>,
    pub exp_month: Option<u8>,
    pub exp_year: Option<u16>,
    pub holder: String,
    pub notes: String,
    pub created_at: u64,
    pub modified_at: u64,
}

// ------------------------------------------------------------------ validation

fn text(s: &str, max: usize, what: &'static str) -> Result<String> {
    let t = s.trim();
    if t.chars().count() > max {
        return Err(VaultError::PolicyViolation(what));
    }
    Ok(t.to_string())
}

fn luhn_ok(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = *d as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// Value of a decimal digit in any common script (ASCII, full-width,
/// Arabic-Indic, Indic scripts, Thai, mathematical digits...), so a card
/// number cannot slip through written with other digit characters.
fn digit_value(c: char) -> Option<u8> {
    const ZEROS: &[u32] = &[
        0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0,
        0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620,
        0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6,
        0x1FBF0,
    ];
    let u = c as u32;
    ZEROS.iter().find(|z| (**z..**z + 10).contains(&u)).map(|z| (u - z) as u8)
}

/// Longest separator accepted between two digit groups of one number
/// ("4111 1111", "4111--1111", "4111 / 1111").
const MAX_SEPARATOR: usize = 3;

/// Refuse text containing something that looks like a full payment-card
/// number. DuoVerrou does not store full card numbers (D11).
///
/// Digits are read in any script; groups may be separated by up to three
/// non-alphanumeric characters (spaces, dots, dashes, slashes...). Any run of
/// consecutive whole groups totalling 13-19 digits, starting like a card
/// (2-6) and passing the Luhn check is refused. Windows inside one longer
/// unbroken number are not checked, so long order or reference numbers are
/// accepted.
pub fn refuse_card_numbers(s: &str) -> Result<()> {
    // Split into numbers made of digit groups.
    let mut numbers: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut groups: Vec<Vec<u8>> = Vec::new();
    let mut group: Vec<u8> = Vec::new();
    let mut sep = 0usize;
    let flush = |groups: &mut Vec<Vec<u8>>, numbers: &mut Vec<Vec<Vec<u8>>>| {
        if !groups.is_empty() {
            numbers.push(std::mem::take(groups));
        }
    };
    for c in s.chars() {
        if let Some(d) = digit_value(c) {
            if group.is_empty() && sep > MAX_SEPARATOR {
                flush(&mut groups, &mut numbers);
            }
            group.push(d);
            sep = 0;
        } else {
            if !group.is_empty() {
                groups.push(std::mem::take(&mut group));
            }
            if c.is_alphanumeric() {
                // A letter (or other numeric sign) ends the number.
                sep = usize::MAX;
                flush(&mut groups, &mut numbers);
            } else {
                sep = sep.saturating_add(1);
            }
        }
    }
    if !group.is_empty() {
        groups.push(group);
    }
    flush(&mut groups, &mut numbers);

    for groups in &numbers {
        for start in 0..groups.len() {
            let mut digits: Vec<u8> = Vec::new();
            for g in &groups[start..] {
                digits.extend_from_slice(g);
                if digits.len() > 19 {
                    break;
                }
                if digits.len() >= 13 && (2..=6).contains(&digits[0]) && luhn_ok(&digits) {
                    return Err(VaultError::PolicyViolation(
                        "this looks like a full card number. DuoVerrou only keeps the last 4 digits",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Check several fields of one item together, so a card number split
/// across fields is also caught.
fn refuse_card_numbers_in(fields: &[&str]) -> Result<()> {
    refuse_card_numbers(&fields.join(" "))
}

fn valid_ref(id: &Option<String>) -> Result<Option<String>> {
    match id {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => {
            let s = s.trim().to_ascii_lowercase();
            if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(VaultError::PolicyViolation("invalid reference to another item"));
            }
            Ok(Some(s))
        }
    }
}

// ------------------------------------------------------------------ calculations

/// Monthly equivalent of a price billed every `interval`, rounded half-even
/// to the currency's minor unit. Uses the Gregorian average month
/// (146 097 days / 4800 months), exact rational arithmetic.
pub fn monthly_equivalent(price: &Money, interval: &Interval) -> Money {
    let c = interval.count as i128;
    let minor = match interval.unit {
        IntervalUnit::Day => mul_div_round_half_even(price.minor, 146_097, 4800 * c),
        IntervalUnit::Week => mul_div_round_half_even(price.minor, 146_097, 33_600 * c),
        IntervalUnit::Month => mul_div_round_half_even(price.minor, 1, c),
        IntervalUnit::Year => mul_div_round_half_even(price.minor, 1, 12 * c),
    };
    Money { minor, currency: price.currency.clone() }
}

/// Yearly equivalent (Gregorian average year, 146 097 / 400 days).
pub fn annual_equivalent(price: &Money, interval: &Interval) -> Money {
    let c = interval.count as i128;
    let minor = match interval.unit {
        IntervalUnit::Day => mul_div_round_half_even(price.minor, 146_097, 400 * c),
        IntervalUnit::Week => mul_div_round_half_even(price.minor, 146_097, 2800 * c),
        IntervalUnit::Month => mul_div_round_half_even(price.minor, 12, c),
        IntervalUnit::Year => mul_div_round_half_even(price.minor, 1, c),
    };
    Money { minor, currency: price.currency.clone() }
}

impl Subscription {
    /// Next billing date on or after `today`, or None for plans that do not
    /// bill (cancelled, expired, paused, or a trial the user cancelled).
    pub fn next_due(&self, today: Date) -> Result<Option<Date>> {
        if matches!(self.status, SubscriptionStatus::Cancelled | SubscriptionStatus::Expired | SubscriptionStatus::Paused) {
            return Ok(None);
        }
        if let Some(t) = &self.trial {
            if self.status == SubscriptionStatus::Trial {
                if t.cancelled {
                    return Ok(None);
                }
                // During a trial the first charge (if known) is the next due date.
                return Ok(t.first_charge_date.filter(|d| *d >= today));
            }
        }
        if let Some(o) = self.next_due_override.filter(|d| *d >= today) {
            return Ok(Some(o));
        }
        self.price_on(today).1.next_on_or_after(self.anchor_date, today).map(Some)
    }

    /// Price and billing interval in force on `day`: the recorded change
    /// with the latest effective date on or before it (a later record wins
    /// a tie). A change dated in the future does not count yet. Before the
    /// first change takes effect, the earliest one is used.
    pub fn price_on(&self, day: Date) -> (Money, Interval) {
        let h = self.price_history.iter().enumerate();
        h.clone()
            .filter(|(_, c)| c.effective_date <= day)
            .max_by_key(|(i, c)| (c.effective_date, *i))
            .or_else(|| h.min_by_key(|(i, c)| (c.effective_date, *i)))
            .map_or_else(|| (self.price.clone(), self.interval), |(_, c)| (c.price.clone(), c.interval))
    }

    /// Counts towards recurring cost (trials and stopped plans do not).
    pub fn is_billing(&self) -> bool {
        matches!(self.status, SubscriptionStatus::Active | SubscriptionStatus::PaymentFailed)
    }
}

/// Totals per currency (amounts in different currencies are never added).
pub fn totals_by_currency(items: impl IntoIterator<Item = Money>) -> Vec<Money> {
    let mut out: Vec<Money> = Vec::new();
    for m in items {
        match out.iter_mut().find(|t| t.currency == m.currency) {
            Some(t) => t.minor = t.minor.saturating_add(m.minor),
            None => out.push(m),
        }
    }
    out.sort_by(|a, b| a.currency.cmp(&b.currency));
    out
}

// ------------------------------------------------------------------ building records

fn build_subscription(input: &SubscriptionInput, previous: Option<&Subscription>, today: Date) -> Result<Subscription> {
    let name = text(&input.name, MAX_TEXT, "the name is too long")?;
    if name.is_empty() {
        return Err(VaultError::PolicyViolation("a subscription needs a name"));
    }
    let price = input.price.clone().ok_or(VaultError::PolicyViolation("a subscription needs a price"))?;
    price.validate()?;
    if price.minor < 0 {
        return Err(VaultError::PolicyViolation("a subscription price cannot be negative"));
    }
    let interval = input.interval.ok_or(VaultError::PolicyViolation("a subscription needs a billing interval"))?;
    interval.validate()?;
    let anchor = input.anchor_date.ok_or(VaultError::PolicyViolation("a subscription needs a first billing date"))?;
    if let Some(t) = &input.trial {
        if let Some(p) = &t.expected_price {
            p.validate()?;
            if p.minor < 0 {
                return Err(VaultError::PolicyViolation("the expected price after the trial cannot be negative"));
            }
        }
        if t.start.is_some_and(|s| s > t.end) {
            return Err(VaultError::PolicyViolation("the trial ends before it starts"));
        }
    }
    let status = input.status.unwrap_or(if input.trial.is_some() { SubscriptionStatus::Trial } else { SubscriptionStatus::Active });
    let t = now();
    let effective = input.change_effective_date.unwrap_or(today);

    let mut price_history = previous.map(|p| p.price_history.clone()).unwrap_or_default();
    let price_changed = previous.is_none_or(|p| p.price != price || p.interval != interval);
    // A currency change (e.g. after moving country) is recorded like any other price change.
    if price_changed {
        let effective_date = if previous.is_some() { effective } else { input.start_date.unwrap_or(anchor) };
        // The newest decision wins: a scheduled change that has not taken
        // effect yet (dated after today) and would apply on or after this
        // one is withdrawn. Changes that already took effect stay history.
        price_history.retain(|c| !(c.effective_date > today && c.effective_date >= effective_date));
        // Back to the price already in force on that date: nothing to add.
        let in_force = price_history
            .iter()
            .enumerate()
            .filter(|(_, c)| c.effective_date <= effective_date)
            .max_by_key(|(i, c)| (c.effective_date, *i))
            .map(|(_, c)| (&c.price, c.interval));
        if in_force != Some((&price, interval)) {
            price_history.push(PriceChange { price: price.clone(), interval, effective_date, recorded_at: t });
        }
    }
    let mut status_history = previous.map(|p| p.status_history.clone()).unwrap_or_default();
    if previous.is_none_or(|p| p.status != status) {
        status_history.push(StatusChange { status, at: t });
    }
    // Bounded history: past the limit the oldest changes are dropped, so a
    // long-lived plan can always still be edited (or cancelled).
    trim_oldest(&mut price_history);
    trim_oldest(&mut status_history);
    let category = text(&input.category, MAX_TEXT, "the category is too long")?;
    let description = text(&input.description, MAX_NOTES, "the description is too long")?;
    let notes = text(&input.notes, MAX_NOTES, "the notes are too long")?;
    refuse_card_numbers_in(&[&name, &category, &description, &notes])?;
    Ok(Subscription {
        id: previous.map(|p| p.id.clone()).unwrap_or_default(),
        name,
        url: text(&input.url, 2000, "the address is too long")?,
        domain: text(&input.domain, 253, "the domain is too long")?.to_ascii_lowercase(),
        category,
        description,
        price,
        interval,
        anchor_date: anchor,
        start_date: input.start_date,
        next_due_override: input.next_due_override,
        trial: input.trial.clone(),
        status,
        payment_method_id: valid_ref(&input.payment_method_id)?,
        cancel_url: text(&input.cancel_url, 2000, "the cancellation address is too long")?,
        notes,
        price_history,
        status_history,
        created_at: previous.map_or(t, |p| p.created_at),
        modified_at: t,
    })
}

fn trim_oldest<T>(v: &mut Vec<T>) {
    if v.len() > MAX_HISTORY {
        let extra = v.len() - MAX_HISTORY;
        v.drain(..extra);
    }
}

fn build_payment(input: &PaymentInput, previous: Option<&Payment>) -> Result<Payment> {
    let amount = input.amount.clone().ok_or(VaultError::PolicyViolation("a payment needs an amount"))?;
    amount.validate()?;
    let status = input.status.unwrap_or(PaymentStatus::Expected);
    match status {
        PaymentStatus::Expected if input.expected_date.is_none() => {
            return Err(VaultError::PolicyViolation("an expected payment needs an expected date"))
        }
        PaymentStatus::Paid | PaymentStatus::Refunded if input.paid_date.is_none() => {
            return Err(VaultError::PolicyViolation("a paid or refunded payment needs the date it happened"))
        }
        _ => {}
    }
    if amount.minor < 0 && status != PaymentStatus::Refunded {
        return Err(VaultError::PolicyViolation("only refunds can be negative"));
    }
    if status == PaymentStatus::Refunded && amount.minor > 0 {
        // Money that came back: always negative, so totals never count it as spending.
        return Err(VaultError::PolicyViolation("enter a refund as a negative amount"));
    }
    let service = text(&input.service, MAX_TEXT, "the service name is too long")?;
    if service.is_empty() && input.subscription_id.as_deref().unwrap_or("").is_empty() {
        return Err(VaultError::PolicyViolation("a payment needs a service name or a subscription"));
    }
    let notes = text(&input.notes, MAX_NOTES, "the notes are too long")?;
    refuse_card_numbers_in(&[&service, &notes])?;
    let t = now();
    Ok(Payment {
        id: previous.map(|p| p.id.clone()).unwrap_or_default(),
        subscription_id: valid_ref(&input.subscription_id)?,
        service,
        amount,
        expected_date: input.expected_date,
        paid_date: input.paid_date,
        status,
        method_id: valid_ref(&input.method_id)?,
        source: input.source,
        notes,
        created_at: previous.map_or(t, |p| p.created_at),
        modified_at: t,
    })
}

fn build_method(input: &PaymentMethodInput, previous: Option<&PaymentMethod>) -> Result<PaymentMethod> {
    let kind = input.method_type.ok_or(VaultError::PolicyViolation("choose the type of payment method"))?;
    let nickname = text(&input.nickname, MAX_TEXT, "the nickname is too long")?;
    if nickname.is_empty() {
        return Err(VaultError::PolicyViolation("give the payment method a nickname"));
    }
    let is_card = matches!(kind, MethodKind::CreditCard | MethodKind::DebitCard);
    let last4 = match input.last4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if is_card && s.len() == 4 && s.bytes().all(|c| c.is_ascii_digit()) => Some(s.to_string()),
        Some(_) if !is_card => return Err(VaultError::PolicyViolation("only cards have last 4 digits")),
        Some(_) => return Err(VaultError::PolicyViolation("enter exactly the last 4 digits of the card")),
    };
    if let Some(m) = input.exp_month {
        if !(1..=12).contains(&m) {
            return Err(VaultError::PolicyViolation("the expiry month must be 1 to 12"));
        }
    }
    if let Some(y) = input.exp_year {
        if !(2000..=2100).contains(&y) {
            return Err(VaultError::PolicyViolation("the expiry year is not valid"));
        }
    }
    if input.exp_month.is_some() != input.exp_year.is_some() {
        return Err(VaultError::PolicyViolation("enter both the expiry month and year, or neither"));
    }
    let brand = text(&input.brand, 60, "the brand is too long")?;
    let holder = text(&input.holder, MAX_TEXT, "the cardholder name is too long")?;
    let notes = text(&input.notes, MAX_NOTES, "the notes are too long")?;
    // All fields together, so a number split across them is caught too.
    refuse_card_numbers_in(&[&nickname, &brand, &holder, &notes, last4.as_deref().unwrap_or("")])?;
    let t = now();
    Ok(PaymentMethod {
        id: previous.map(|p| p.id.clone()).unwrap_or_default(),
        method_type: kind,
        nickname,
        brand,
        last4,
        exp_month: input.exp_month,
        exp_year: input.exp_year,
        holder,
        notes,
        created_at: previous.map_or(t, |p| p.created_at),
        modified_at: t,
    })
}

impl PaymentMethod {
    /// Card that expires before `today` or within `days` of it.
    pub fn expires_within(&self, today: Date, days: i64) -> bool {
        let (Some(m), Some(y)) = (self.exp_month, self.exp_year) else { return false };
        // A card is valid through the last day of its expiry month.
        let Ok(first) = Date::new(y as i32, m, 1) else { return false };
        let Ok(last) = first.add_months(1).and_then(|d| d.add_days(-1)) else { return false };
        last.to_days() - today.to_days() <= days
    }
}

// ------------------------------------------------------------------ vault operations

impl Session {
    pub fn list_subscriptions(&self) -> Result<Vec<Subscription>> {
        let mut v: Vec<Subscription> = self.list_items(KIND_SUBSCRIPTION)?;
        v.sort_by_key(|s| s.name.to_lowercase());
        Ok(v)
    }

    pub fn get_subscription(&self, id: &str) -> Result<Subscription> {
        self.get_item(KIND_SUBSCRIPTION, id)
    }

    /// Create (`id` = None) or update. Price changes are appended to the
    /// history with their effective date; nothing earlier is overwritten.
    pub fn save_subscription(&mut self, id: Option<&str>, input: &SubscriptionInput, today: Date) -> Result<String> {
        let previous = id.map(|i| self.get_subscription(i)).transpose()?;
        if let Some(m) = valid_ref(&input.payment_method_id)? {
            self.get_payment_method(&m).map_err(|_| VaultError::PolicyViolation("that payment method no longer exists"))?;
        }
        let mut s = build_subscription(input, previous.as_ref(), today)?;
        self.put_item(KIND_SUBSCRIPTION, previous.as_ref().map(|p| p.id.as_str()), |id| {
            s.id = id.to_string();
            s.clone()
        })
    }

    /// Deletes a subscription. Payments and accounts that pointed to it
    /// lose that link in the same commit and are otherwise kept (payment
    /// history survives; a payment without a service name gets the
    /// subscription's name so it stays identifiable).
    pub fn delete_subscription(&mut self, id: &str) -> Result<()> {
        let sub = self.get_subscription(id)?;
        let t = now();
        let mut rewrites = Vec::new();
        for mut p in self.list_payments()? {
            if p.subscription_id.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(&sub.id)) {
                p.subscription_id = None;
                if p.service.is_empty() {
                    p.service = sub.name.clone();
                }
                p.modified_at = t;
                rewrites.push((p.id.clone(), Session::encode_item(KIND_PAYMENT, &p)?));
            }
        }
        for mut e in self.all_entries()? {
            if e.data.subscription_id.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(&sub.id)) {
                e.data.subscription_id = None;
                e.modified_at = t;
                rewrites.push((e.id.clone(), Session::encode_entry(&e)?));
            }
        }
        self.delete_and_rewrite(KIND_SUBSCRIPTION, &sub.id, rewrites)
    }

    pub fn list_payments(&self) -> Result<Vec<Payment>> {
        let mut v: Vec<Payment> = self.list_items(KIND_PAYMENT)?;
        // Newest first by the most relevant date.
        v.sort_by_key(|p| std::cmp::Reverse(p.paid_date.or(p.expected_date)));
        Ok(v)
    }

    pub fn get_payment(&self, id: &str) -> Result<Payment> {
        self.get_item(KIND_PAYMENT, id)
    }

    pub fn save_payment(&mut self, id: Option<&str>, input: &PaymentInput) -> Result<String> {
        let previous = id.map(|i| self.get_payment(i)).transpose()?;
        if let Some(s) = valid_ref(&input.subscription_id)? {
            self.get_subscription(&s).map_err(|_| VaultError::PolicyViolation("that subscription no longer exists"))?;
        }
        if let Some(m) = valid_ref(&input.method_id)? {
            self.get_payment_method(&m).map_err(|_| VaultError::PolicyViolation("that payment method no longer exists"))?;
        }
        let mut p = build_payment(input, previous.as_ref())?;
        self.put_item(KIND_PAYMENT, previous.as_ref().map(|p| p.id.as_str()), |id| {
            p.id = id.to_string();
            p.clone()
        })
    }

    pub fn delete_payment(&mut self, id: &str) -> Result<()> {
        self.delete_item(KIND_PAYMENT, id)
    }

    pub fn list_payment_methods(&self) -> Result<Vec<PaymentMethod>> {
        let mut v: Vec<PaymentMethod> = self.list_items(KIND_PAYMENT_METHOD)?;
        v.sort_by_key(|m| m.nickname.to_lowercase());
        Ok(v)
    }

    pub fn get_payment_method(&self, id: &str) -> Result<PaymentMethod> {
        self.get_item(KIND_PAYMENT_METHOD, id)
    }

    pub fn save_payment_method(&mut self, id: Option<&str>, input: &PaymentMethodInput) -> Result<String> {
        let previous = id.map(|i| self.get_payment_method(i)).transpose()?;
        let mut m = build_method(input, previous.as_ref())?;
        self.put_item(KIND_PAYMENT_METHOD, previous.as_ref().map(|p| p.id.as_str()), |id| {
            m.id = id.to_string();
            m.clone()
        })
    }

    /// Refused while subscriptions or payments still use the method, so no
    /// reference is left dangling.
    pub fn delete_payment_method(&mut self, id: &str) -> Result<()> {
        let id_l = id.to_ascii_lowercase();
        let used = self.list_subscriptions()?.iter().any(|s| s.payment_method_id.as_deref() == Some(&id_l))
            || self.list_payments()?.iter().any(|p| p.method_id.as_deref() == Some(&id_l));
        if used {
            return Err(VaultError::PolicyViolation("this payment method is still linked to subscriptions or payments"));
        }
        self.delete_item(KIND_PAYMENT_METHOD, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(minor: i64, c: &str) -> Money {
        Money::new(minor, c).unwrap()
    }

    #[test]
    fn equivalents_are_exact() {
        let monthly = Interval { unit: IntervalUnit::Month, count: 1 };
        let yearly = Interval { unit: IntervalUnit::Year, count: 1 };
        let quarterly = Interval { unit: IntervalUnit::Month, count: 3 };
        let weekly = Interval { unit: IntervalUnit::Week, count: 1 };
        assert_eq!(annual_equivalent(&m(999, "EUR"), &monthly), m(11_988, "EUR"));
        assert_eq!(monthly_equivalent(&m(9_900, "EUR"), &yearly), m(825, "EUR"));
        assert_eq!(monthly_equivalent(&m(1000, "EUR"), &quarterly), m(333, "EUR"));
        // 7.00/week * 146097/33600 = 30.436875 -> 30.44
        assert_eq!(monthly_equivalent(&m(700, "EUR"), &weekly), m(3044, "EUR"));
        assert_eq!(annual_equivalent(&m(100, "JPY"), &weekly), m(5218, "JPY"));
    }

    #[test]
    fn price_change_is_appended_not_overwritten() {
        let today = Date::parse("2026-03-10").unwrap();
        let mut input = SubscriptionInput {
            name: "Synthetic Stream".into(),
            price: Some(m(999, "EUR")),
            interval: Some(Interval { unit: IntervalUnit::Month, count: 1 }),
            anchor_date: Some(Date::parse("2026-01-15").unwrap()),
            ..Default::default()
        };
        let s1 = build_subscription(&input, None, today).unwrap();
        assert_eq!(s1.price_history.len(), 1);
        input.price = Some(m(1299, "EUR"));
        input.change_effective_date = Some(Date::parse("2026-04-15").unwrap());
        let s2 = build_subscription(&input, Some(&s1), today).unwrap();
        assert_eq!(s2.price_history.len(), 2);
        assert_eq!(s2.price_history[0].price, m(999, "EUR"));
        assert_eq!(s2.price_history[1].price, m(1299, "EUR"));
        assert_eq!(s2.price_history[1].effective_date.to_string(), "2026-04-15");
        // Saving again without a change adds nothing.
        let s3 = build_subscription(&input, Some(&s2), today).unwrap();
        assert_eq!(s3.price_history.len(), 2);
    }

    #[test]
    fn trial_and_stopped_plans_do_not_bill() {
        let today = Date::parse("2026-03-10").unwrap();
        let mut input = SubscriptionInput {
            name: "Synthetic Trial".into(),
            price: Some(m(500, "EUR")),
            interval: Some(Interval { unit: IntervalUnit::Month, count: 1 }),
            anchor_date: Some(Date::parse("2026-03-17").unwrap()),
            trial: Some(Trial { start: None, end: Date::parse("2026-03-16").unwrap(), first_charge_date: None, expected_price: None, auto_converts: AutoConvert::Unknown, cancelled: false }),
            ..Default::default()
        };
        let s = build_subscription(&input, None, today).unwrap();
        assert_eq!(s.status, SubscriptionStatus::Trial);
        assert!(!s.is_billing());
        assert_eq!(s.next_due(today).unwrap(), None, "first charge unknown: never assumed");
        input.status = Some(SubscriptionStatus::Cancelled);
        let c = build_subscription(&input, Some(&s), today).unwrap();
        assert_eq!(c.next_due(today).unwrap(), None);
        assert_eq!(c.status_history.len(), 2, "status history kept");
    }

    #[test]
    fn payments_never_change_status_by_themselves() {
        let input = PaymentInput { service: "Synthetic".into(), amount: Some(m(999, "EUR")), status: Some(PaymentStatus::Paid), ..Default::default() };
        assert!(build_payment(&input, None).is_err(), "paid needs the date it happened");
        let expected = PaymentInput { service: "Synthetic".into(), amount: Some(m(999, "EUR")), expected_date: Some(Date::parse("2020-01-01").unwrap()), ..Default::default() };
        let p = build_payment(&expected, None).unwrap();
        assert_eq!(p.status, PaymentStatus::Expected, "a past expected date does not make it paid");
        let negative = PaymentInput { amount: Some(m(-100, "EUR")), ..expected.clone() };
        assert!(build_payment(&negative, None).is_err());
    }

    #[test]
    fn card_numbers_and_cvv_are_never_stored() {
        // Synthetic test numbers (published test PANs), never real cards.
        assert!(refuse_card_numbers("card 4111 1111 1111 1111 exp").is_err());
        assert!(refuse_card_numbers("5555-5555-5555-4444").is_err());
        assert!(refuse_card_numbers("order 12345678 ref 2026").is_ok());
        assert!(refuse_card_numbers("phone +33 6 12 34 56 78").is_ok());
        let base = PaymentMethodInput { method_type: Some(MethodKind::CreditCard), nickname: "Synthetic Visa".into(), ..Default::default() };
        assert!(build_method(&PaymentMethodInput { last4: Some("1111".into()), ..base.clone() }, None).is_ok());
        assert!(build_method(&PaymentMethodInput { last4: Some("4111111111111111".into()), ..base.clone() }, None).is_err());
        assert!(build_method(&PaymentMethodInput { last4: Some("12a4".into()), ..base.clone() }, None).is_err());
        assert!(build_method(&PaymentMethodInput { notes: "4111111111111111 cvv 123".into(), ..base.clone() }, None).is_err());
        assert!(build_method(&PaymentMethodInput { exp_month: Some(13), exp_year: Some(2030), ..base.clone() }, None).is_err());
        assert!(build_method(&PaymentMethodInput { method_type: Some(MethodKind::Paypal), last4: Some("1111".into()), ..base }, None).is_err());
    }

    #[test]
    fn card_numbers_cannot_slip_through() {
        // Synthetic published test number 4111 1111 1111 1111 in many disguises.
        for t in [
            "4111.1111.1111.1111",
            "4111/1111/1111/1111",
            "4111_1111_1111_1111",
            "4111\t1111\t1111\t1111",
            "4111  1111  1111  1111",
            "4111 - 1111 - 1111 - 1111",
            "\u{ff14}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}\u{ff11}",
            "\u{664}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}\u{661}",
            "4111111111111111 1234",
            "378282246310005", // Amex test number
        ] {
            assert!(refuse_card_numbers(t).is_err(), "{t:?} must be refused");
        }
        // Split across fields of one payment method.
        let split = PaymentMethodInput {
            method_type: Some(MethodKind::CreditCard),
            nickname: "4111 1111".into(),
            brand: "1111 1111".into(),
            ..Default::default()
        };
        assert!(build_method(&split, None).is_err());
        let in_notes = PaymentInput { service: "Synthetic".into(), amount: Some(m(1, "EUR")), expected_date: Some(Date::parse("2026-01-01").unwrap()), notes: "4111.1111.1111.1111".into(), ..Default::default() };
        assert!(build_payment(&in_notes, None).is_err());
        let in_sub = SubscriptionInput { notes: "card 4111-1111-1111-1111".into(), ..sub("Synthetic") };
        assert!(build_subscription(&in_sub, None, Date::parse("2026-03-10").unwrap()).is_err());
    }

    #[test]
    fn ordinary_numbers_are_not_mistaken_for_cards() {
        // Long unbroken order / reference numbers are never cut into windows.
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..1000 {
            let mut d = String::new();
            for _ in 0..20 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                d.push(char::from(b'0' + (x % 10) as u8));
            }
            assert!(refuse_card_numbers(&format!("order {d}")).is_ok(), "{d}");
        }
        assert!(refuse_card_numbers("ref 41111111111111110000").is_ok(), "21 digits: not a card");
        assert!(refuse_card_numbers("4111111111111111 is not a card when it starts").is_err());
        assert!(refuse_card_numbers("1111111111111111111").is_ok(), "cards start with 2-6");
        assert!(refuse_card_numbers("call 01 23 45 67 89 on 2026-03-10").is_ok());
    }

    fn sub(name: &str) -> SubscriptionInput {
        SubscriptionInput {
            name: name.into(),
            price: Some(m(999, "EUR")),
            interval: Some(Interval { unit: IntervalUnit::Month, count: 1 }),
            anchor_date: Some(Date::parse("2026-01-15").unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn a_long_history_never_blocks_editing() {
        let today = Date::parse("2026-03-10").unwrap();
        let mut input = sub("Synthetic Busy");
        let mut s = build_subscription(&input, None, today).unwrap();
        for i in 0..(MAX_HISTORY + 20) {
            input.price = Some(m(1000 + i as i64, "EUR"));
            input.status = Some(if i % 2 == 0 { SubscriptionStatus::Paused } else { SubscriptionStatus::Active });
            s = build_subscription(&input, Some(&s), today).unwrap();
        }
        assert_eq!(s.price_history.len(), MAX_HISTORY);
        assert_eq!(s.price_history.last().unwrap().price, m(1000 + MAX_HISTORY as i64 + 19, "EUR"), "newest kept");
        input.status = Some(SubscriptionStatus::Cancelled);
        assert_eq!(build_subscription(&input, Some(&s), today).unwrap().status, SubscriptionStatus::Cancelled);
    }

    #[test]
    fn a_future_price_change_does_not_count_yet() {
        let today = Date::parse("2026-03-10").unwrap();
        let mut input = sub("Synthetic Later");
        let s1 = build_subscription(&input, None, today).unwrap();
        input.price = Some(m(1299, "EUR"));
        input.change_effective_date = Some(Date::parse("2026-04-15").unwrap());
        let s2 = build_subscription(&input, Some(&s1), today).unwrap();
        assert_eq!(s2.price_on(today).0, m(999, "EUR"));
        assert_eq!(s2.price_on(Date::parse("2026-04-14").unwrap()).0, m(999, "EUR"));
        assert_eq!(s2.price_on(Date::parse("2026-04-15").unwrap()).0, m(1299, "EUR"));
        // Before the plan's first price takes effect, that first price is shown.
        assert_eq!(s2.price_on(Date::parse("2025-01-01").unwrap()).0, m(999, "EUR"));
    }

    #[test]
    fn a_trial_price_cannot_be_negative() {
        let today = Date::parse("2026-03-10").unwrap();
        let input = SubscriptionInput {
            trial: Some(Trial { start: None, end: today, first_charge_date: None, expected_price: Some(m(-1, "EUR")), auto_converts: AutoConvert::Unknown, cancelled: false }),
            ..sub("Synthetic Trial")
        };
        assert!(build_subscription(&input, None, today).is_err());
    }

    #[test]
    fn card_expiry_window() {
        let pm = PaymentMethod {
            id: String::new(), method_type: MethodKind::CreditCard, nickname: "x".into(), brand: String::new(), last4: None,
            exp_month: Some(4), exp_year: Some(2026), holder: String::new(), notes: String::new(), created_at: 0, modified_at: 0,
        };
        assert!(pm.expires_within(Date::parse("2026-03-10").unwrap(), 60));
        assert!(!pm.expires_within(Date::parse("2026-01-01").unwrap(), 60));
        assert!(pm.expires_within(Date::parse("2026-06-01").unwrap(), 0), "already expired");
    }

    #[test]
    fn totals_never_mix_currencies() {
        let t = totals_by_currency([m(999, "EUR"), m(500, "USD"), m(1, "EUR")]);
        assert_eq!(t, vec![m(1000, "EUR"), m(500, "USD")]);
    }
}
