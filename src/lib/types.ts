// Mirrors the Rust models in src-tauri/core/src/models and the snapshot types
// in src-tauri/src/services/application_service.rs.

export type NetStatus = "allowed" | "blocked" | "unknown";

export interface ProcessInfo {
  pid: number;
  ppid: number;
  name: string;
  exe_path: string | null;
  display_name: string | null;
  /** FILETIME ticks (100ns since 1601). 0 = unknown. */
  start_time: number;
}

export interface Rule {
  path: string;
  display_name: string;
  created_at: number; // unix seconds
  parent_path: string | null;
  pending_until: number | null; // unix seconds
  enforced: boolean;
  filter_count: number;
}

export interface Application {
  id: string;
  name: string;
  display_name: string;
  exe_path: string | null;
  path_accessible: boolean;
  running: boolean;
  pids: number[];
  process_count: number;
  processes: ProcessInfo[];
  status: NetStatus;
  rule: Rule | null;
  connection_count: number;
  established_count: number;
  listening_count: number;
  uses_network: boolean;
  can_block: boolean;
  cannot_block_reason: string | null;
}

export type ConnectionKind = "established" | "listening" | "transitional" | "udp_endpoint";

export interface Connection {
  pid: number;
  process_start: number | null;
  process_name: string;
  app_id: string | null;
  app_name: string;
  protocol: "TCP" | "UDP";
  ipv6: boolean;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  state: string;
  kind: ConnectionKind;
}

export interface Stats {
  running_apps: number;
  blocked_apps: number;
  established_connections: number;
  listening_sockets: number;
  total_sockets: number;
  protection: "ok" | "no_rules" | "degraded" | "service_down";
  protection_detail: string;
}

export interface ServiceStatus {
  version: string;
  elevated: boolean;
  wfp_ready: boolean;
  engine_error: string | null;
  rule_count: number;
  filter_count: number;
  db_path: string;
  log_path: string;
}

export interface ServiceInfo {
  state: "running" | "not_running" | "";
  status: ServiceStatus | null;
  message: string | null;
  ui_elevated: boolean;
}

export interface Snapshot {
  timestamp_ms: number;
  applications: Application[];
  connections: Connection[];
  stats: Stats;
  service: ServiceInfo;
  errors: string[];
  refresh_count: number;
}

export interface ProcessBrief {
  pid: number;
  name: string;
  exe_path: string | null;
}

export interface ProcessEvents {
  started: ProcessBrief[];
  terminated: ProcessBrief[];
}

export interface Settings {
  refresh_secs: number;
  confirm_secs: number;
  include_children: boolean;
}

export interface BlockResult {
  rules: Rule[];
  terminated_connections: number;
  failed_terminations: number;
  remaining_established: number;
  remaining_ipv6: number;
  warnings: string[];
}

export interface AppTraffic {
  app_key: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_today: number;
  tx_today: number;
}

export interface TrafficBucket {
  bucket_start: number;
  bucket_secs: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface TrafficSummary {
  active: boolean;
  error: string | null;
  method: string;
  total_rx_today: number;
  total_tx_today: number;
  apps: AppTraffic[];
  hourly_today: TrafficBucket[];
}

export type BudgetPeriod = "daily" | "weekly" | "monthly";
export type LimitAction = "notify" | "throttle" | "block" | "block_period";

export interface DataBudget {
  id: number;
  period: BudgetPeriod;
  limit_bytes: number;
  warn_threshold_pct: number;
  limit_action: LimitAction;
  period_start: number;
  active: boolean;
  updated_at: number;
}

export interface AppAllocation {
  app_key: string;
  budget_id: number;
  limit_bytes: number;
  warn_threshold_pct: number;
  limit_action: LimitAction;
  updated_at: number;
}

export interface AllocationStatus {
  allocation: AppAllocation;
  consumed_rx: number;
  consumed_tx: number;
  consumed_total: number;
  remaining_bytes: number;
  usage_pct: number;
  threshold_reached: boolean;
  exceeded: boolean;
}

export interface UsagePrediction {
  avg_hourly_bytes: number;
  avg_daily_bytes: number;
  estimated_days_remaining: number | null;
  estimated_exhaustion_at: number | null;
  sufficient_data: boolean;
  sample_hours: number;
  note: string;
}

export interface UsageAlert {
  id: number;
  kind: string;
  severity: string;
  app_key: string | null;
  message: string;
  created_at: number;
  acknowledged_at: number | null;
}

export interface BudgetOverview {
  budget: DataBudget | null;
  consumed_rx: number;
  consumed_tx: number;
  consumed_total: number;
  remaining_bytes: number;
  usage_pct: number;
  threshold_reached: boolean;
  exceeded: boolean;
  prediction: UsagePrediction;
  allocations: AllocationStatus[];
  alerts: UsageAlert[];
}

export type OperatingMode = "ultimate_lockdown" | "controlled" | "auto" | "custom";
export type DomainAction = "allow" | "block";

export interface DomainRule {
  id: number;
  app_key: string | null;
  domain: string;
  action: DomainAction;
  expires_at: number | null;
  created_at: number;
}

export interface ForegroundPolicy {
  enabled: boolean;
  monitoring_only: boolean;
  grace_secs: number;
  exempt_apps: string[];
}

export interface PolicyConfig {
  mode: OperatingMode;
  kill_switch: boolean;
  default_deny: boolean;
  auto_alert_mb_per_hour: number;
  foreground: ForegroundPolicy;
}

export interface PolicyState {
  config: PolicyConfig;
  domain_rules: DomainRule[];
  domain_note: string;
}

export interface ForegroundApp {
  pid: number | null;
  exe_path: string | null;
  app_key: string | null;
  window_title: string | null;
}
