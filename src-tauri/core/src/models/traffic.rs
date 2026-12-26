//! Data structures for measured per-application and system network usage.

use serde::{Deserialize, Serialize};

/// Cumulative and today's measured traffic totals for one executable key.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AppTraffic {
    /// Normalized executable path (matches `Application::id`), or `pid:<n>` if path was inaccessible.
    pub app_key: String,
    /// Total measured bytes received across the queried history window.
    pub rx_bytes: u64,
    /// Total measured bytes sent across the queried history window.
    pub tx_bytes: u64,
    /// Measured bytes received since local/UTC day start.
    pub rx_today: u64,
    /// Measured bytes sent since local/UTC day start.
    pub tx_today: u64,
}

/// Time-bucketed measured traffic aggregate (used for persistence and charts).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficBucket {
    pub bucket_start: i64,
    pub bucket_secs: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Live traffic-monitoring state and aggregated usage returned over IPC to the UI.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct TrafficSummary {
    /// True when the ETW capture session is actively running.
    pub active: bool,
    /// Human-readable error if the ETW collector could not start or stopped unexpectedly.
    pub error: Option<String>,
    /// Label describing the capture mechanism (e.g. `ETW (Microsoft-Windows-Kernel-Network)`).
    pub method: String,
    /// Total measured download bytes across all apps today (UTC).
    pub total_rx_today: u64,
    /// Total measured upload bytes across all apps today (UTC).
    pub total_tx_today: u64,
    /// Per-application measured traffic totals sorted by combined bytes descending.
    pub apps: Vec<AppTraffic>,
    /// Hourly aggregated traffic buckets for today (UTC).
    pub hourly_today: Vec<TrafficBucket>,
}
