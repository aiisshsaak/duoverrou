//! Calendar dates for billing (no time of day, no time zone).
//!
//! A renewal "on the 31st" is a calendar fact, not an instant, so billing
//! dates are stored as `YYYY-MM-DD` and never converted through UTC (which
//! is how off-by-one-day renewal errors happen). Recurrences are computed
//! from the original anchor date each time, so month-end dates clamp
//! (Jan 31 -> Feb 28/29) without drifting (-> Mar 31, not Mar 28).
//! Event timestamps elsewhere stay UTC Unix seconds.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

pub const MIN_YEAR: i32 = 1970;
pub const MAX_YEAR: i32 = 9999;

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i32, m: u8) -> u8 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        _ => 28,
    }
}

impl Date {
    pub fn new(year: i32, month: u8, day: u8) -> Result<Date> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return Err(VaultError::PolicyViolation("not a valid calendar date"));
        }
        Ok(Date { year, month, day })
    }

    /// Strict `YYYY-MM-DD`.
    pub fn parse(s: &str) -> Result<Date> {
        let bad = || VaultError::PolicyViolation("dates must look like 2026-01-31");
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(bad());
        }
        let num = |r: std::ops::Range<usize>| -> Result<u32> {
            let t = &s[r];
            if !t.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad());
            }
            t.parse().map_err(|_| bad())
        };
        Date::new(num(0..4)? as i32, num(5..7)? as u8, num(8..10)? as u8)
    }

    /// Days since 1970-01-01 (H. Hinnant's days_from_civil).
    pub fn to_days(self) -> i64 {
        let (y, m, d) = (self.year as i64, self.month as i64, self.day as i64);
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(z: i64) -> Result<Date> {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
        let y = if m <= 2 { y + 1 } else { y };
        Date::new(y as i32, m, d)
    }

    pub fn add_days(self, n: i64) -> Result<Date> {
        Date::from_days(self.to_days().checked_add(n).ok_or(VaultError::PolicyViolation("date out of range"))?)
    }

    /// Add whole months; the day is clamped to the target month's length.
    pub fn add_months(self, n: i64) -> Result<Date> {
        let idx = self.year as i64 * 12 + (self.month as i64 - 1) + n;
        let y = idx.div_euclid(12);
        let m = (idx.rem_euclid(12) + 1) as u8;
        if !(MIN_YEAR as i64..=MAX_YEAR as i64).contains(&y) {
            return Err(VaultError::PolicyViolation("date out of range"));
        }
        let y = y as i32;
        Date::new(y, m, self.day.min(days_in_month(y, m)))
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for Date {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Date, D::Error> {
        let s = String::deserialize(d)?;
        Date::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntervalUnit {
    Day,
    Week,
    Month,
    Year,
}

/// "Every `count` `unit`s": monthly = 1 month, quarterly = 3 months,
/// yearly = 1 year, weekly = 1 week, custom = anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    pub unit: IntervalUnit,
    pub count: u16,
}

pub const MAX_INTERVAL_COUNT: u16 = 999;

impl Interval {
    pub fn validate(&self) -> Result<()> {
        if self.count == 0 || self.count > MAX_INTERVAL_COUNT {
            return Err(VaultError::PolicyViolation("billing interval must be between 1 and 999"));
        }
        Ok(())
    }

    /// The `k`-th occurrence after `anchor` (k = 0 is the anchor itself),
    /// always computed from the anchor so month-end dates do not drift.
    pub fn occurrence(&self, anchor: Date, k: i64) -> Result<Date> {
        let c = self.count as i64;
        match self.unit {
            IntervalUnit::Day => anchor.add_days(k * c),
            IntervalUnit::Week => anchor.add_days(k * c * 7),
            IntervalUnit::Month => anchor.add_months(k * c),
            IntervalUnit::Year => anchor.add_months(k * c * 12),
        }
    }

    /// First occurrence on or after `today` (the anchor if it is in the future).
    pub fn next_on_or_after(&self, anchor: Date, today: Date) -> Result<Date> {
        self.validate()?;
        if anchor >= today {
            return Ok(anchor);
        }
        let elapsed = today.to_days() - anchor.to_days();
        let c = self.count as i64;
        // Estimate k, then step forward; the estimate is never past the answer.
        let mut k = match self.unit {
            IntervalUnit::Day => elapsed / c,
            IntervalUnit::Week => elapsed / (7 * c),
            IntervalUnit::Month => (elapsed / 31) / c,
            IntervalUnit::Year => (elapsed / 366) / c,
        };
        loop {
            let d = self.occurrence(anchor, k)?;
            if d >= today {
                return Ok(d);
            }
            k += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Date {
        Date::parse(s).unwrap()
    }

    #[test]
    fn parse_and_validate() {
        assert_eq!(d("2026-01-31").to_string(), "2026-01-31");
        assert!(Date::parse("2026-02-29").is_err(), "2026 is not a leap year");
        assert!(Date::parse("2028-02-29").is_ok());
        assert!(Date::parse("2026-13-01").is_err());
        assert!(Date::parse("2026-1-1").is_err());
        assert!(Date::parse("26-01-01x").is_err());
        assert!(Date::parse("+026-01-01").is_err());
    }

    #[test]
    fn day_numbers_round_trip() {
        assert_eq!(d("1970-01-01").to_days(), 0);
        assert_eq!(d("2000-03-01").to_days(), 11017);
        for n in (0..2_900_000).step_by(997) {
            assert_eq!(Date::from_days(n).unwrap().to_days(), n);
        }
    }

    #[test]
    fn month_end_clamps_without_drift() {
        let monthly = Interval { unit: IntervalUnit::Month, count: 1 };
        let a = d("2026-01-31");
        let got: Vec<String> = (0..4).map(|k| monthly.occurrence(a, k).unwrap().to_string()).collect();
        assert_eq!(got, ["2026-01-31", "2026-02-28", "2026-03-31", "2026-04-30"]);
        let yearly = Interval { unit: IntervalUnit::Year, count: 1 };
        assert_eq!(yearly.occurrence(d("2028-02-29"), 1).unwrap().to_string(), "2029-02-28");
        assert_eq!(yearly.occurrence(d("2028-02-29"), 4).unwrap().to_string(), "2032-02-29");
    }

    #[test]
    fn next_occurrence() {
        let monthly = Interval { unit: IntervalUnit::Month, count: 1 };
        assert_eq!(monthly.next_on_or_after(d("2026-01-31"), d("2026-03-01")).unwrap(), d("2026-03-31"));
        assert_eq!(monthly.next_on_or_after(d("2026-01-31"), d("2026-02-28")).unwrap(), d("2026-02-28"));
        assert_eq!(monthly.next_on_or_after(d("2027-05-10"), d("2026-03-01")).unwrap(), d("2027-05-10"), "future anchor");
        let quarterly = Interval { unit: IntervalUnit::Month, count: 3 };
        assert_eq!(quarterly.next_on_or_after(d("2025-11-15"), d("2026-03-01")).unwrap(), d("2026-05-15"));
        let weekly = Interval { unit: IntervalUnit::Week, count: 1 };
        assert_eq!(weekly.next_on_or_after(d("2026-01-01"), d("2026-01-09")).unwrap(), d("2026-01-15"));
        let every10 = Interval { unit: IntervalUnit::Day, count: 10 };
        assert_eq!(every10.next_on_or_after(d("2026-01-01"), d("2026-01-11")).unwrap(), d("2026-01-11"));
        assert!(Interval { unit: IntervalUnit::Month, count: 0 }.next_on_or_after(d("2026-01-01"), d("2026-02-01")).is_err());
    }
}
