use chrono::{DateTime, Months, Utc};

use crate::routes::plans::BillingInterval;


pub fn period_end(
    anchor: DateTime<Utc>,
    interval: BillingInterval,
    n: u32,
) -> Option<DateTime<Utc>> {
    let months_per_period: u32 = match interval {
        BillingInterval::Monthly => 1,
        BillingInterval::Yearly => 12,
    };
    let total_months = months_per_period.checked_mul(n)?;
    anchor.checked_add_months(Months::new(total_months))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn dt(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap()
    }

    #[test]
    fn normal_month() {
        assert_eq!(
            period_end(dt(2026, 1, 15), BillingInterval::Monthly, 1),
            Some(dt(2026, 2, 15))
        );
    }

    #[test]
    fn month_end_clamp() {
        assert_eq!(
            period_end(dt(2026, 1, 31), BillingInterval::Monthly, 1),
            Some(dt(2026, 2, 28))
        );
    }

    #[test]
    fn drift_check() {
        assert_eq!(
            period_end(dt(2026, 1, 31), BillingInterval::Monthly, 2),
            Some(dt(2026, 3, 31))
        );
    }

    #[test]
    fn year_rollover() {
        assert_eq!(
            period_end(dt(2026, 12, 15), BillingInterval::Monthly, 1),
            Some(dt(2027, 1, 15))
        );
    }

    #[test]
    fn yearly() {
        assert_eq!(
            period_end(dt(2026, 6, 15), BillingInterval::Yearly, 1),
            Some(dt(2027, 6, 15))
        );
    }

    #[test]
    fn leap_day() {
        assert_eq!(
            period_end(dt(2028, 2, 29), BillingInterval::Yearly, 1),
            Some(dt(2029, 2, 28))
        );
    }

    #[test]
    fn zero_periods() {
        let anchor = dt(2026, 1, 15);
        assert_eq!(
            period_end(anchor, BillingInterval::Monthly, 0),
            Some(anchor)
        );
        assert_eq!(period_end(anchor, BillingInterval::Yearly, 0), Some(anchor));
    }
}
