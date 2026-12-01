//! Exact money: integer minor units + ISO 4217 currency code.
//!
//! No floating point anywhere. Conversions between billing periods use exact
//! rational factors (Gregorian average: 146 097 days per 400 years) and a
//! single rounding rule, round-half-to-even, applied once at the end.
//! Amounts in different currencies are never added together.

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// ISO 4217 codes DuoVerrou knows, with their number of decimal places.
/// Unknown codes are refused rather than guessed, so an amount is never
/// shown with the wrong number of decimals.
const CURRENCIES: &[(&str, u8)] = &[
    ("EUR", 2), ("USD", 2), ("GBP", 2), ("CHF", 2), ("CAD", 2), ("AUD", 2), ("NZD", 2),
    ("SEK", 2), ("NOK", 2), ("DKK", 2), ("PLN", 2), ("CZK", 2), ("HUF", 2), ("RON", 2),
    ("BGN", 2), ("TRY", 2), ("UAH", 2), ("RUB", 2), ("ZAR", 2), ("BRL", 2), ("MXN", 2),
    ("ARS", 2), ("COP", 2), ("INR", 2), ("CNY", 2), ("HKD", 2), ("SGD", 2), ("TWD", 2),
    ("THB", 2), ("MYR", 2), ("IDR", 2), ("PHP", 2), ("ILS", 2), ("AED", 2), ("SAR", 2),
    ("QAR", 2), ("EGP", 2), ("MAD", 2), ("DZD", 2), ("NGN", 2), ("KES", 2),
    ("JPY", 0), ("KRW", 0), ("ISK", 0), ("CLP", 0), ("VND", 0), ("XOF", 0), ("XAF", 0),
    ("XPF", 0), ("PYG", 0), ("UGX", 0),
    ("BHD", 3), ("KWD", 3), ("OMR", 3), ("JOD", 3), ("TND", 3), ("LYD", 3), ("IQD", 3),
];

/// Number of decimal places of a supported ISO 4217 currency.
pub fn minor_units(code: &str) -> Option<u8> {
    CURRENCIES.iter().find(|(c, _)| *c == code).map(|(_, d)| *d)
}

/// Largest absolute amount accepted (in minor units): far above any real
/// subscription, and small enough that period conversions cannot overflow.
pub const MAX_ABS_MINOR: i64 = 1_000_000_000_000_000; // 10^15

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Money {
    /// Amount in minor units (cents for EUR, yen for JPY, fils for BHD).
    /// Negative only for refunds.
    pub minor: i64,
    /// ISO 4217 code, upper case.
    pub currency: String,
}

impl Money {
    pub fn new(minor: i64, currency: &str) -> Result<Money> {
        let m = Money { minor, currency: currency.trim().to_ascii_uppercase() };
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<()> {
        if minor_units(&self.currency).is_none() {
            return Err(VaultError::PolicyViolation("unknown or unsupported currency code"));
        }
        if self.minor.unsigned_abs() > MAX_ABS_MINOR as u64 {
            return Err(VaultError::PolicyViolation("amount is out of range"));
        }
        Ok(())
    }

    /// Parse a user-typed decimal amount ("9.99", "9,99", "1 299,00", "-5")
    /// exactly, for the given currency. More decimals than the currency
    /// allows are refused, never rounded.
    pub fn parse(text: &str, currency: &str) -> Result<Money> {
        let code = currency.trim().to_ascii_uppercase();
        let decimals = minor_units(&code).ok_or(VaultError::PolicyViolation("unknown or unsupported currency code"))? as usize;
        let bad = || VaultError::PolicyViolation("not a valid amount");
        let s: String = text.trim().chars().filter(|c| !matches!(c, ' ' | '\u{a0}' | '\u{202f}' | '\'')).collect();
        let (neg, s) = match s.strip_prefix('-') {
            Some(r) => (true, r.to_string()),
            None => (false, s),
        };
        let s = s.replace(',', ".");
        let mut parts = s.split('.');
        let whole = parts.next().ok_or_else(bad)?;
        let frac = parts.next().unwrap_or("");
        if parts.next().is_some() || whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        if frac.len() > decimals {
            return Err(VaultError::PolicyViolation("too many decimal places for this currency"));
        }
        let mut digits = whole.to_string();
        digits.push_str(frac);
        digits.extend(std::iter::repeat_n('0', decimals - frac.len()));
        if digits.len() > 18 {
            return Err(VaultError::PolicyViolation("amount is out of range"));
        }
        let v: i64 = digits.parse().map_err(|_| bad())?;
        Money::new(if neg { -v } else { v }, &code)
    }

    /// Plain decimal text with the currency's exact number of decimals,
    /// e.g. "9.99 EUR", "1500 JPY", "-1.250 BHD". Locale formatting is the UI's job.
    pub fn display(&self) -> String {
        let d = minor_units(&self.currency).unwrap_or(2) as u32;
        let sign = if self.minor < 0 { "-" } else { "" };
        let abs = self.minor.unsigned_abs();
        if d == 0 {
            return format!("{sign}{abs} {}", self.currency);
        }
        let p = 10u64.pow(d);
        format!("{sign}{}.{:0width$} {}", abs / p, abs % p, self.currency, width = d as usize)
    }
}

/// a * num / den rounded half-to-even, exact (i128 intermediate).
pub fn mul_div_round_half_even(a: i64, num: i128, den: i128) -> i64 {
    assert!(den > 0, "denominator must be positive");
    let n = a as i128 * num;
    let q = n.div_euclid(den);
    let r = n.rem_euclid(den); // 0 <= r < den
    let twice = 2 * r;
    let q = if twice > den || (twice == den && q % 2 != 0) { q + 1 } else { q };
    q as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_is_exact_and_strict() {
        assert_eq!(Money::parse("9.99", "eur").unwrap(), Money { minor: 999, currency: "EUR".into() });
        assert_eq!(Money::parse("9,99", "EUR").unwrap().minor, 999);
        assert_eq!(Money::parse("1 299,5", "EUR").unwrap().minor, 129_950);
        assert_eq!(Money::parse("1500", "JPY").unwrap().minor, 1500);
        assert_eq!(Money::parse("1.250", "BHD").unwrap().minor, 1250);
        assert_eq!(Money::parse("-5", "USD").unwrap().minor, -500);
        assert!(Money::parse("9.999", "EUR").is_err(), "no silent rounding");
        assert!(Money::parse("15.5", "JPY").is_err());
        assert!(Money::parse("9.9.9", "EUR").is_err());
        assert!(Money::parse("abc", "EUR").is_err());
        assert!(Money::parse("", "EUR").is_err());
        assert!(Money::parse("1e3", "EUR").is_err());
        assert!(Money::parse("9.99", "XYZ").is_err(), "unknown currency refused");
        assert!(Money::parse("99999999999999999999", "EUR").is_err());
    }

    #[test]
    fn display_uses_the_currency_decimals() {
        assert_eq!(Money::new(999, "EUR").unwrap().display(), "9.99 EUR");
        assert_eq!(Money::new(5, "EUR").unwrap().display(), "0.05 EUR");
        assert_eq!(Money::new(1500, "JPY").unwrap().display(), "1500 JPY");
        assert_eq!(Money::new(-1250, "BHD").unwrap().display(), "-1.250 BHD");
    }

    #[test]
    fn half_even_rounding() {
        assert_eq!(mul_div_round_half_even(5, 1, 2), 2); // 2.5 -> 2
        assert_eq!(mul_div_round_half_even(7, 1, 2), 4); // 3.5 -> 4
        assert_eq!(mul_div_round_half_even(-5, 1, 2), -2); // -2.5 -> -2
        assert_eq!(mul_div_round_half_even(-7, 1, 2), -4);
        assert_eq!(mul_div_round_half_even(10, 1, 3), 3);
        assert_eq!(mul_div_round_half_even(MAX_ABS_MINOR, 146_097, 400), MAX_ABS_MINOR / 400 * 146_097);
    }
}
