import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  BlockResult,
  BudgetOverview,
  BudgetPeriod,
  Connection,
  DomainAction,
  ForegroundApp,
  LimitAction,
  PolicyConfig,
  PolicyState,
  ProcessEvents,
  Settings,
  Snapshot,
  TrafficSummary,
} from "./types";

/** True only inside the Ephemeter desktop shell. In a plain browser there is
 *  no Rust backend, so NO data is shown - nothing is simulated. */
export const isDesktop = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export const api = {
  getSnapshot: () => invoke<Snapshot>("get_snapshot"),
  refreshNow: () => invoke<void>("refresh_now"),
  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (settings: Settings) => invoke<Settings>("set_settings", { settings }),
  getConnections: (appId?: string) => invoke<Connection[]>("get_connections", { appId: appId ?? null }),
  blockApplication: (appId: string, includeChildren: boolean) =>
    invoke<BlockResult>("block_application", { appId, includeChildren }),
  unblockApplication: (appId: string) => invoke<void>("unblock_application", { appId }),
  confirmRule: (appId: string) => invoke<void>("confirm_rule", { appId }),
  installService: () => invoke<string>("install_service"),
  recoverNow: () => invoke<string>("recover_now"),
  getCrashLog: (maxLines = 200) => invoke<string>("get_crash_log", { maxLines }),
  exportLogs: () => invoke<string>("export_logs"),
  getTrafficSummary: (days = 7) => invoke<TrafficSummary>("get_traffic_summary", { days }),
  getBudgetOverview: () => invoke<BudgetOverview>("get_budget_overview"),
  setBudget: (period: BudgetPeriod, limitBytes: number, warnThresholdPct: number, limitAction: LimitAction) =>
    invoke<BudgetOverview>("set_budget", { period, limitBytes, warnThresholdPct, limitAction }),
  clearBudget: () => invoke<BudgetOverview>("clear_budget"),
  setAppAllocation: (appKey: string, limitBytes: number, warnThresholdPct: number, limitAction: LimitAction) =>
    invoke<BudgetOverview>("set_app_allocation", { appKey, limitBytes, warnThresholdPct, limitAction }),
  deleteAppAllocation: (appKey: string) => invoke<BudgetOverview>("delete_app_allocation", { appKey }),
  ackAlert: (id: number) => invoke<BudgetOverview>("ack_alert", { id }),
  getPolicyState: () => invoke<PolicyState>("get_policy_state"),
  setPolicyConfig: (config: PolicyConfig) => invoke<PolicyState>("set_policy_config", { config }),
  addDomainRule: (appKey: string | null, domain: string, action: DomainAction, durationMins: number | null) =>
    invoke<PolicyState>("add_domain_rule", { appKey, domain, action, durationMins }),
  deleteDomainRule: (id: number) => invoke<PolicyState>("delete_domain_rule", { id }),
  getForegroundApp: () => invoke<ForegroundApp>("get_foreground_app"),
};

export function onSnapshot(cb: (s: Snapshot) => void): Promise<UnlistenFn> {
  return listen<Snapshot>("snapshot", (e) => cb(e.payload));
}

export function onProcessEvents(cb: (e: ProcessEvents) => void): Promise<UnlistenFn> {
  return listen<ProcessEvents>("process-events", (e) => cb(e.payload));
}

export const errText = (e: unknown): string =>
  typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
