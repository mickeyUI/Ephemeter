//! Data models for global budgets, per-application allocations, usage
//! predictions, and threshold alerts.

use serde::{Deserialize, Serialize};

/// Supported budget reset periods.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BudgetPeriod {
    Daily,
    Weekly,
    Monthly,
}

impl BudgetPeriod {
    /// Convert the enum variant to its SQLite string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetPeriod::Daily => "daily",
            BudgetPeriod::Weekly => "weekly",
            BudgetPeriod::Monthly => "monthly",
        }
    }

    /// Parse a SQLite string representation into a `BudgetPeriod`.
    pub fn from_db(s: &str) -> Self {
        match s {
            "daily" => BudgetPeriod::Daily,
            "weekly" => BudgetPeriod::Weekly,
            _ => BudgetPeriod::Monthly,
        }
    }

    /// Return the nominal duration of the period in seconds.
    pub fn duration_secs(self) -> i64 {
        match self {
            BudgetPeriod::Daily => 86_400,
            BudgetPeriod::Weekly => 7 * 86_400,
            BudgetPeriod::Monthly => 30 * 86_400,
        }
    }
}

/// Action taken when a budget or allocation limit is exhausted.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LimitAction {
    Notify,
    Throttle,
    Block,
    BlockPeriod,
}

impl LimitAction {
    /// Convert the enum variant to its SQLite string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            LimitAction::Notify => "notify",
            LimitAction::Throttle => "throttle",
            LimitAction::Block => "block",
            LimitAction::BlockPeriod => "block_period",
        }
    }

    /// Parse a SQLite string representation into a `LimitAction`.
    pub fn from_db(s: &str) -> Self {
        match s {
            "throttle" => LimitAction::Throttle,
            "block" => LimitAction::Block,
            "block_period" => LimitAction::BlockPeriod,
            _ => LimitAction::Notify,
        }
    }
}

/// Persisted global data budget configuration.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DataBudget {
    pub id: i64,
    pub period: BudgetPeriod,
    pub limit_bytes: u64,
    pub warn_threshold_pct: u8,
    pub limit_action: LimitAction,
    pub period_start: i64,
    pub active: bool,
    pub updated_at: i64,
}

/// Persisted per-application data allocation tied to a global budget.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppAllocation {
    pub app_key: String,
    pub budget_id: i64,
    pub limit_bytes: u64,
    pub warn_threshold_pct: u8,
    pub limit_action: LimitAction,
    pub updated_at: i64,
}

/// Live consumption status for a single per-application allocation.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AllocationStatus {
    pub allocation: AppAllocation,
    pub consumed_rx: u64,
    pub consumed_tx: u64,
    pub consumed_total: u64,
    pub remaining_bytes: u64,
    pub usage_pct: f64,
    pub threshold_reached: bool,
    pub exceeded: bool,
}

/// Rolling-average forecast of remaining data lifetime.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UsagePrediction {
    pub avg_hourly_bytes: u64,
    pub avg_daily_bytes: u64,
    pub estimated_days_remaining: Option<f64>,
    pub estimated_exhaustion_at: Option<i64>,
    pub sufficient_data: bool,
    pub sample_hours: u64,
    pub note: String,
}

/// Persisted warning/critical usage alert.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UsageAlert {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub app_key: Option<String>,
    pub message: String,
    pub created_at: i64,
    pub acknowledged_at: Option<i64>,
}

/// Full budget, allocation, prediction, and alert overview returned over IPC.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct BudgetOverview {
    pub budget: Option<DataBudget>,
    pub consumed_rx: u64,
    pub consumed_tx: u64,
    pub consumed_total: u64,
    pub remaining_bytes: u64,
    pub usage_pct: f64,
    pub threshold_reached: bool,
    pub exceeded: bool,
    pub prediction: UsagePrediction,
    pub allocations: Vec<AllocationStatus>,
    pub alerts: Vec<UsageAlert>,
}
