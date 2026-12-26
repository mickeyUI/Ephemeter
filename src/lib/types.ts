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
