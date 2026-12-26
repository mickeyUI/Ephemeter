//! Pure budget period, threshold, and rolling-average prediction calculations.

use crate::models::{BudgetPeriod, TrafficBucket, UsagePrediction};

/// Compute the UTC start timestamp of the current budget period containing `now`.
pub fn period_start_for(now: i64, period: BudgetPeriod) -> i64 {
    let day = now - (now % 86_400);
    match period {
        BudgetPeriod::Daily => day,
        BudgetPeriod::Weekly => {
            // Unix epoch (1970-01-01) was a Thursday (offset 3 days from Monday).
            let days_since_epoch = day / 86_400;
            let weekday_from_mon = (days_since_epoch + 3).rem_euclid(7);
            day - weekday_from_mon * 86_400
        }
        BudgetPeriod::Monthly => {
            // Rolling 30-day window anchored cleanly to midnight UTC boundaries.
            let dur = period.duration_secs();
            day - (day % dur)
        }
    }
}

/// Compute usage percentage clamped to `[0.0, 999.9]` without division by zero.
pub fn usage_pct(consumed: u64, limit: u64) -> f64 {
    if limit == 0 {
        return 0.0;
    }
    ((consumed as f64 / limit as f64) * 100.0).min(999.9)
}

/// Estimate how long `remaining_bytes` will last from recent hourly traffic buckets.
/// Handles insufficient or zero historical data honestly without fabricating numbers.
pub fn compute_prediction(
    remaining_bytes: Option<u64>,
    hourly_buckets: &[TrafficBucket],
    now: i64,
) -> UsagePrediction {
    let non_empty: Vec<&TrafficBucket> = hourly_buckets
        .iter()
        .filter(|b| b.rx_bytes > 0 || b.tx_bytes > 0)
        .collect();

    if non_empty.is_empty() {
        return UsagePrediction {
            sufficient_data: false,
            note: "Not enough traffic history yet. Keep Ephemeter running to collect usage samples.".into(),
            ..Default::default()
        };
    }

    let first_start = non_empty.iter().map(|b| b.bucket_start).min().unwrap_or(now);
    let elapsed_hours = ((now - first_start).max(3600) as f64) / 3600.0;
    let sample_hours = elapsed_hours.ceil().max(1.0) as u64;
    let total_bytes: u64 = non_empty
        .iter()
        .map(|b| b.rx_bytes.saturating_add(b.tx_bytes))
        .sum();

    let avg_hourly_f = total_bytes as f64 / elapsed_hours;
    let avg_hourly_bytes = avg_hourly_f.round() as u64;
    let avg_daily_bytes = (avg_hourly_f * 24.0).round() as u64;

    let (estimated_days_remaining, estimated_exhaustion_at, note) = match remaining_bytes {
        None => (
            None,
            None,
            "Set a global data budget to estimate remaining days and exhaustion date.".into(),
        ),
        Some(0) => (
            Some(0.0),
            Some(now),
            "Your current data budget is exhausted.".into(),
        ),
        Some(_) if avg_hourly_f <= 0.0 => (
            None,
            None,
            "Usage rate is currently zero; cannot estimate exhaustion date.".into(),
        ),
        Some(rem) => {
            let hours_left = rem as f64 / avg_hourly_f;
            let days_left = (hours_left / 24.0 * 10.0).round() / 10.0;
            let exhaustion_at = now + (hours_left.min(3650.0 * 24.0) * 3600.0) as i64;
            let msg = if sample_hours < 24 {
                format!(
                    "Early estimate based on {sample_hours} hour(s) of data; accuracy improves after 24+ hours."
                )
            } else {
                format!("Rolling average computed from {sample_hours} hour(s) of measured traffic.")
            };
            (Some(days_left), Some(exhaustion_at), msg)
        }
    };

    UsagePrediction {
        avg_hourly_bytes,
        avg_daily_bytes,
        estimated_days_remaining,
        estimated_exhaustion_at,
        sufficient_data: true,
        sample_hours,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_pct_handles_zero_and_normal() {
        assert_eq!(usage_pct(500, 0), 0.0);
        assert!((usage_pct(250, 1000) - 25.0).abs() < 0.01);
        assert!((usage_pct(1500, 1000) - 150.0).abs() < 0.01);
    }

    #[test]
    fn period_start_aligns_daily_and_weekly() {
        // 2026-12-26 is a Saturday; midnight UTC of 2026-12-26
        let sat = 1_798_243_200; // 2026-12-26T00:00:00Z
        let sat_noon = sat + 12 * 3600;
        assert_eq!(period_start_for(sat_noon, BudgetPeriod::Daily), sat);
        let mon = period_start_for(sat_noon, BudgetPeriod::Weekly);
        assert_eq!(mon, sat - 5 * 86_400);
        assert!(period_start_for(sat_noon, BudgetPeriod::Monthly) <= sat_noon);
    }

    #[test]
    fn prediction_handles_empty_and_active_buckets() {
        let now = 100_000;
        let empty = compute_prediction(Some(1_000_000), &[], now);
        assert!(!empty.sufficient_data);
        assert!(empty.estimated_days_remaining.is_none());

        // 24 hours of traffic averaging 100 MB/hour = 2.4 GB/day
        let mb = 1024 * 1024u64;
        let buckets = vec![
            TrafficBucket { bucket_start: now - 24 * 3600, bucket_secs: 3600, rx_bytes: 1200 * mb, tx_bytes: 0 },
            TrafficBucket { bucket_start: now - 3600, bucket_secs: 3600, rx_bytes: 1200 * mb, tx_bytes: 0 },
        ];
        let pred = compute_prediction(Some(4800 * mb), &buckets, now);
        assert!(pred.sufficient_data);
        assert_eq!(pred.sample_hours, 24);
        assert!((pred.estimated_days_remaining.unwrap() - 2.0).abs() < 0.05);
        assert!(pred.estimated_exhaustion_at.is_some());

        let exhausted = compute_prediction(Some(0), &buckets, now);
        assert_eq!(exhausted.estimated_days_remaining, Some(0.0));
    }
}
