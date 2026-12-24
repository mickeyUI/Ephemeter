use serde::{Deserialize, Serialize};

/// A single OS process. Identity is (pid, start_time) - never the PID alone,
/// because Windows reuses PIDs.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub display_name: Option<String>,
    /// Process creation time as FILETIME ticks (100ns since 1601-01-01).
    /// 0 when the process could not be opened (protected / other session).
    pub start_time: u64,
}

impl ProcessInfo {
    /// Stable identity string that survives PID reuse.
    pub fn identity(&self) -> String {
        format!("{}:{}", self.pid, self.start_time)
    }
}

/// A persisted block rule as reported by the enforcement service.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rule {
    pub path: String,
    pub display_name: String,
    /// Unix seconds when the rule was applied.
    pub created_at: i64,
    /// Set when this rule was added as a child-process rule of another rule.
    pub parent_path: Option<String>,
    /// Unix seconds. While set, the rule is on "probation" and the service
    /// will roll it back automatically unless it is confirmed.
    pub pending_until: Option<i64>,
    /// True when the expected WFP filters are present in the engine right now.
    #[serde(default)]
    pub enforced: bool,
    #[serde(default)]
    pub filter_count: u32,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetStatus {
    Allowed,
    Blocked,
    /// Enforcement service unreachable - we do not guess.
    Unknown,
}

/// A group of processes sharing one executable, plus its rule/connection info.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Application {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub exe_path: Option<String>,
    pub path_accessible: bool,
    pub running: bool,
    pub pids: Vec<u32>,
    pub process_count: usize,
    pub processes: Vec<ProcessInfo>,
    pub status: NetStatus,
    pub rule: Option<Rule>,
    pub connection_count: usize,
    pub established_count: usize,
    pub listening_count: usize,
    pub uses_network: bool,
    pub can_block: bool,
    pub cannot_block_reason: Option<String>,
}
