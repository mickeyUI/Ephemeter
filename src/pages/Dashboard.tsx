import { useCallback, useEffect, useState } from "react";
import { api, errText } from "@/lib/api";
import { fileName, fmtBytes } from "@/lib/format";
import { useStore } from "@/lib/store";
import type { BudgetOverview, PolicyState, TrafficSummary } from "@/lib/types";
import { Badge, Btn, Card, Modal, PageHeader } from "@/components/ui";
import { cn } from "@/utils/cn";

/** Metric summary tile shown across the top of the Dashboard. */
function Stat({ label, value, hint, tone }: { label: string; value: number | string; hint?: string; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">{label}</div>
      <div className={cn("mt-1 text-2xl font-semibold text-zinc-100", tone)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-zinc-500">{hint}</div>}
    </Card>
  );
}

const PROTECTION = {
  ok: { label: "Rules enforced", tone: "green" as const, dot: "bg-emerald-500" },
  no_rules: { label: "No blocks configured", tone: "slate" as const, dot: "bg-zinc-500" },
  degraded: { label: "Degraded", tone: "amber" as const, dot: "bg-amber-500" },
  service_down: { label: "Service not running", tone: "red" as const, dot: "bg-red-500" },
};

/**
 * Overview dashboard showing real WFP enforcement status, operating mode,
 * live ETW data usage, budget/prediction summary, top consuming apps, and
 * a quick global kill-switch control.
 */
export function Dashboard({ goto }: { goto: (p: "apps" | "data" | "policies" | "settings") => void }) {
  const { snapshot, events, installService, refresh, notify } = useStore();
  const [traffic, setTraffic] = useState<TrafficSummary | null>(null);
  const [budget, setBudget] = useState<BudgetOverview | null>(null);
  const [policy, setPolicy] = useState<PolicyState | null>(null);
  const [confirmKill, setConfirmKill] = useState(false);

  const loadMetrics = useCallback(async () => {
    try {
      const [t, b, p] = await Promise.all([
        api.getTrafficSummary(7),
        api.getBudgetOverview(),
        api.getPolicyState(),
      ]);
      setTraffic(t);
      setBudget(b);
      setPolicy(p);
    } catch {
      // Service may not be running; snapshot banner already communicates that.
    }
  }, []);

  useEffect(() => {
    loadMetrics();
    const id = setInterval(loadMetrics, 5000);
    return () => clearInterval(id);
  }, [loadMetrics]);

  const toggleKillSwitch = async (enable: boolean) => {
    if (!policy) return;
    try {
      const next = await api.setPolicyConfig({ ...policy.config, kill_switch: enable });
      setPolicy(next);
      notify(enable ? "info" : "success", enable ? "Global kill switch ENABLED." : "Global kill switch disabled; normal access restored.");
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const s = snapshot?.stats;
  const p = s ? PROTECTION[s.protection] : null;
  const svc = snapshot?.service;
  const totalToday = (traffic?.total_rx_today ?? 0) + (traffic?.total_tx_today ?? 0);
  const topApps = (traffic?.apps ?? []).slice(0, 5);

  const appNameForKey = (key: string): string => {
    if (key === "system:idle") return "System Idle";
    if (key === "system:kernel") return "System (Kernel)";
    if (key.startsWith("pid:")) return `PID ${key.slice(4)}`;
    return snapshot?.applications.find((a) => a.id === key)?.display_name ?? fileName(key);
  };

  return (
    <div>
      <PageHeader
        title="Dashboard"
        subtitle="A quick look at your internet status, today’s data usage, and what is allowed to connect."
        right={
          <div className="flex items-center gap-2">
            {policy && (
              <button
                onClick={() => goto("policies")}
                className="rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                Mode: <b className="capitalize">{policy.config.mode.replace("_", " ")}</b>
              </button>
            )}
            <Btn size="sm" onClick={() => { refresh(); loadMetrics(); }}>
              Refresh
            </Btn>
          </div>
        }
      />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="Data used today"
          value={traffic ? fmtBytes(totalToday) : "–"}
          hint={traffic ? `Down ${fmtBytes(traffic.total_rx_today)} · Up ${fmtBytes(traffic.total_tx_today)}` : "Starting usage tracker…"}
        />
        <Stat
          label="Left in your budget"
          value={budget?.budget ? fmtBytes(budget.remaining_bytes) : "No limit"}
          tone={budget?.exceeded ? "text-red-400" : budget?.threshold_reached ? "text-amber-300" : ""}
          hint={budget?.budget ? `${budget.usage_pct.toFixed(1)}% of ${budget.budget.period} limit used` : "Set one in Data management"}
        />
        <Stat
          label="Estimated time left"
          value={budget?.prediction.estimated_days_remaining != null ? `${budget.prediction.estimated_days_remaining.toFixed(1)} days` : "–"}
          hint={budget?.prediction.sufficient_data ? `About ${fmtBytes(budget.prediction.avg_daily_bytes)}/day` : "Still learning your usage"}
        />
        <Stat
          label="Blocked / active"
          value={`${s?.blocked_apps ?? "–"} / ${s?.established_connections ?? "–"}`}
          tone={s && s.blocked_apps > 0 ? "text-red-400" : ""}
          hint={`${s?.running_apps ?? "–"} running apps`}
        />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">Network protection status</h2>
            <div className="flex items-center gap-2">
              {policy?.config.kill_switch && <Badge tone="red">Kill switch ON</Badge>}
              {p && <Badge tone={p.tone}>{p.label}</Badge>}
            </div>
          </div>
          {p && s && (
            <div className="mt-3 flex items-start gap-3">
              <span className={cn("mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full", policy?.config.kill_switch ? "bg-red-500" : p.dot)} />
              <div className="text-sm text-zinc-300">
                {policy?.config.kill_switch
                  ? "All internet access is paused right now. Only Ephemeter itself can run so you can turn it back on anytime."
                  : s.protection_detail}
                <div className="mt-3 flex flex-wrap gap-2">
                  {s.protection === "service_down" && (
                    <Btn variant="primary" size="sm" onClick={installService}>
                      Enable protection (admin)
                    </Btn>
                  )}
                  {policy && (
                    policy.config.kill_switch ? (
                      <Btn variant="success" size="sm" onClick={() => toggleKillSwitch(false)}>
                        Resume internet access
                      </Btn>
                    ) : (
                      <Btn variant="danger" size="sm" onClick={() => setConfirmKill(true)}>
                        Pause all internet
                      </Btn>
                    )
                  )}
                  <Btn size="sm" onClick={() => goto("apps")}>
                    Manage apps →
                  </Btn>
                  <Btn size="sm" onClick={() => goto("data")}>
                    Data management →
                  </Btn>
                </div>
              </div>
            </div>
          )}
          {svc?.status && (
            <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-1 border-t border-zinc-800 pt-3 text-xs text-zinc-300 sm:grid-cols-4">
              <div>
                <dt className="text-zinc-500">Service</dt>
                <dd>v{svc.status.version} · {svc.status.elevated ? "elevated" : "NOT elevated"}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Filtering engine</dt>
                <dd>{svc.status.wfp_ready ? "ready" : "unavailable"}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Rules / WFP filters</dt>
                <dd>{svc.status.rule_count} / {svc.status.filter_count}</dd>
              </div>
              <div>
                <dt className="text-zinc-500">Usage tracker</dt>
                <dd>{traffic?.active ? "Active" : "Paused"}</dd>
              </div>
            </dl>
          )}
          {svc?.status?.engine_error && <div className="mt-3 rounded bg-red-950/70 p-2 text-xs text-red-300">{svc.status.engine_error}</div>}
        </Card>

        <Card className="p-5">
          <h2 className="text-sm font-semibold text-zinc-100">Biggest data users (7 days)</h2>
          <p className="mt-0.5 text-xs text-zinc-500">Total download and upload measured on this PC.</p>
          <ul className="mt-3 space-y-2 text-xs">
            {topApps.length === 0 && <li className="text-zinc-500">No data usage recorded yet — browse normally and check back in a moment.</li>}
            {topApps.map((a) => (
              <li key={a.app_key} className="flex items-center justify-between gap-2">
                <span className="truncate font-medium text-zinc-200" title={a.app_key}>
                  {appNameForKey(a.app_key)}
                </span>
                <span className="shrink-0 font-mono text-zinc-400">{fmtBytes(a.rx_bytes + a.tx_bytes)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Card className="mt-4 p-5">
        <h2 className="text-sm font-semibold text-zinc-100">Recent process activity</h2>
        <p className="mt-0.5 text-xs text-zinc-500">Starts and exits detected by identity (PID + creation time).</p>
        <ul className="mt-3 max-h-48 space-y-1 overflow-auto text-xs">
          {events.length === 0 && <li className="text-zinc-500">No changes since Ephemeter started.</li>}
          {events.slice(0, 30).map((e) => (
            <li key={e.id} className="flex items-center gap-2">
              <span className={cn("h-1.5 w-1.5 rounded-full", e.kind === "started" ? "bg-emerald-500" : "bg-zinc-500")} />
              <span className="font-medium text-zinc-200">{e.name}</span>
              <span className="text-zinc-500">{e.pid}</span>
              <span className="ml-auto text-zinc-500">{e.kind === "started" ? "started" : "exited"} {new Date(e.at).toLocaleTimeString()}</span>
            </li>
          ))}
        </ul>
      </Card>

      {snapshot && snapshot.errors.length > 0 && (
        <Card className="mt-4 border-amber-700/70 bg-amber-950/50 p-4 text-sm text-amber-200">
          {snapshot.errors.map((e, i) => (
            <div key={i}>{e}</div>
          ))}
        </Card>
      )}

      {confirmKill && (
        <Modal
          title="Pause all internet access?"
          onClose={() => setConfirmKill(false)}
          footer={
            <>
              <Btn onClick={() => setConfirmKill(false)}>Cancel</Btn>
              <Btn
                variant="danger"
                onClick={async () => {
                  setConfirmKill(false);
                  await toggleKillSwitch(true);
                }}
              >
                Pause internet
              </Btn>
            </>
          }
        >
          <p>
            This blocks internet access for every app except Ephemeter itself, so you can easily resume whenever you're ready.
          </p>
          <p className="text-xs text-zinc-400">
            Need an emergency reset later? Go to <b>Settings → Remove all Ephemeter rules</b> or run{" "}
            <code className="rounded bg-zinc-950 px-1">ephemeter-svc.exe recover</code> as administrator.
          </p>
        </Modal>
      )}
    </div>
  );
}
