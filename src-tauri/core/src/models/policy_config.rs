//! Data models for operating modes, domain rules, global kill switch, and
//! foreground-only network policy configuration.

use serde::{Deserialize, Serialize};

/// The four central operating modes evaluated by `ephemeter_core::policies`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    UltimateLockdown,
    Controlled,
    Auto,
    Custom,
}

impl Default for OperatingMode {
    fn default() -> Self {
        OperatingMode::Controlled
    }
}

/// Action assigned to a domain rule.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DomainAction {
    Allow,
    Block,
}

impl DomainAction {
    /// Convert the enum variant to its SQLite string value.
    pub fn as_str(self) -> &'static str {
        match self {
            DomainAction::Allow => "allow",
            DomainAction::Block => "block",
        }
    }

    /// Parse a SQLite string value into a `DomainAction`.
    pub fn from_db(s: &str) -> Self {
        match s {
            "allow" => DomainAction::Allow,
            _ => DomainAction::Block,
        }
    }
}

/// Persisted allow/block rule for a domain (global when `app_key` is `None`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DomainRule {
    pub id: i64,
    pub app_key: Option<String>,
    pub domain: String,
    pub action: DomainAction,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

/// Foreground-only access policy configuration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForegroundPolicy {
    pub enabled: bool,
    /// When true, records/shows focus changes without suspending background apps.
    pub monitoring_only: bool,
    pub grace_secs: u32,
    pub exempt_apps: Vec<String>,
}

impl Default for ForegroundPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            monitoring_only: true,
            grace_secs: 15,
            exempt_apps: vec![],
        }
    }
}

/// Persisted global policy configuration stored in SQLite `policy_configs`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    pub mode: OperatingMode,
    pub kill_switch: bool,
    pub default_deny: bool,
    pub auto_alert_mb_per_hour: u64,
    pub foreground: ForegroundPolicy,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            mode: OperatingMode::Controlled,
            kill_switch: false,
            default_deny: false,
            auto_alert_mb_per_hour: 500,
            foreground: ForegroundPolicy::default(),
        }
    }
}

/// Full policy snapshot returned over IPC to the UI.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct PolicyState {
    pub config: PolicyConfig,
    pub domain_rules: Vec<DomainRule>,
    /// Honest limitation notice regarding domain-level visibility.
    pub domain_note: String,
}

/// Live foreground window identity detected from the interactive desktop session.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ForegroundApp {
    pub pid: Option<u32>,
    pub exe_path: Option<String>,
    pub app_key: Option<String>,
    pub window_title: Option<String>,
}
