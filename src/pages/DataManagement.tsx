import { useCallback, useEffect, useState } from "react";
import { api, errText } from "@/lib/api";
import { fileName, fmtBytes, fmtUnix } from "@/lib/format";
import { useStore } from "@/lib/store";
import type { BudgetOverview, BudgetPeriod, LimitAction, TrafficSummary } from "@/lib/types";
import { Badge, Btn, Card, Empty, PageHeader } from "@/components/ui";
import { cn } from "@/utils/cn";

const GB = 1024 * 1024 * 1024;
const MB = 1024 * 1024;

/**
 * Data Management page displaying real ETW-measured traffic, global budgets,
 * per-application allocations, active threshold alerts, and rolling-average
 * predictions of remaining data lifetime.
 */
export function DataManagement() {
  const { snapshot, notify } = useStore();
  const [days, setDays] = useState(7);
  const [data, setData] = useState<TrafficSummary | null>(null);
  const [budget, setBudget] = useState<BudgetOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Global budget form state
  const [period, setPeriod] = useState<BudgetPeriod>("monthly");
  const [limitGb, setLimitGb] = useState("50");
  const [warnPct, setWarnPct] = useState("80");
  const [action, setAction] = useState<LimitAction>("notify");
  const [savingBudget, setSavingBudget] = useState(false);

  // Per-app allocation editor state
  const [editingApp, setEditingApp] = useState<string | null>(null);
  const [allocMb, setAllocMb] = useState("500");
  const [allocAction, setAllocAction] = useState<LimitAction>("notify");

  const load = useCallback(async () => {
    try {
      const [trafficRes, budgetRes] = await Promise.all([
        api.getTrafficSummary(days),
        api.getBudgetOverview(),
      ]);
      setData(trafficRes);
      setBudget(budgetRes);
      setError(null);
    } catch (e) {
      setError(errText(e));
    } finally {
      setLoading(false);
    }
  }, [days]);

  useEffect(() => {
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, [load]);

  // Sync form defaults once when an existing budget loads.
  useEffect(() => {
    if (!budget?.budget) return;
    setPeriod(budget.budget.period);
    setLimitGb((budget.budget.limit_bytes / GB).toFixed(budget.budget.limit_bytes % GB === 0 ? 0 : 1));
    setWarnPct(String(budget.budget.warn_threshold_pct));
    setAction(budget.budget.limit_action);
  }, [budget?.budget?.id, budget?.budget?.updated_at]);

  const appNameForKey = (key: string): string => {
    if (key === "system:idle") return "System Idle";
    if (key === "system:kernel") return "System (Kernel)";
    if (key.startsWith("pid:")) return `PID ${key.slice(4)} (path unavailable)`;
    const match = snapshot?.applications.find((a) => a.id === key);
    return match?.display_name ?? fileName(key);
  };

  const handleSaveBudget = async () => {
    const parsedGb = Number(limitGb);
    const parsedWarn = Number(warnPct);
    if (!Number.isFinite(parsedGb) || parsedGb <= 0) {
      notify("error", "Enter a valid budget limit greater than 0 GB.");
      return;
    }
    setSavingBudget(true);
    try {
      const res = await api.setBudget(period, Math.round(parsedGb * GB), Math.max(1, Math.min(100, Math.round(parsedWarn || 80))), action);
      setBudget(res);
      notify("success", "Global data budget saved.");
    } catch (e) {
      notify("error", errText(e));
    } finally {
      setSavingBudget(false);
    }
  };

  const handleClearBudget = async () => {
    try {
      const res = await api.clearBudget();
      setBudget(res);
      notify("info", "Global data budget cleared.");
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const handleSaveAlloc = async (appKey: string) => {
    const parsedMb = Number(allocMb);
    if (!Number.isFinite(parsedMb) || parsedMb <= 0) {
      notify("error", "Enter a valid allocation greater than 0 MB.");
      return;
    }
    try {
      const res = await api.setAppAllocation(appKey, Math.round(parsedMb * MB), 80, allocAction);
      setBudget(res);
      setEditingApp(null);
      notify("success", `Allocation saved for ${appNameForKey(appKey)}.`);
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const handleDeleteAlloc = async (appKey: string) => {
    try {
      const res = await api.deleteAppAllocation(appKey);
      setBudget(res);
      notify("info", `Allocation removed for ${appNameForKey(appKey)}.`);
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const handleAckAlert = async (id: number) => {
    try {
      const res = await api.ackAlert(id);
      setBudget(res);
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const totalToday = (data?.total_rx_today ?? 0) + (data?.total_tx_today ?? 0);
  const maxHourBytes = Math.max(1, ...(data?.hourly_today ?? []).map((h) => h.rx_bytes + h.tx_bytes));
  const pred = budget?.prediction;
  const activeBudget = budget?.budget;
  const allocByKey = new Map((budget?.allocations ?? []).map((a) => [a.allocation.app_key, a]));

  return (
    <div className="space-y-4">
      <PageHeader
        title="Data Management"
        subtitle="Track how much data your PC uses, set budgets, limit individual apps, and see how long your allowance should last."
        right={
          <div className="flex items-center gap-2">
            {data?.active ? <Badge tone="green">Tracking active</Badge> : <Badge tone="amber">Tracking paused</Badge>}
            <select
              className="rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1.5 text-xs text-zinc-200"
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            >
              <option value={1}>Today</option>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
            </select>
            <Btn size="sm" onClick={load}>
              Refresh
            </Btn>
          </div>
        }
      />

      {error && (
        <Card className="border-red-800/70 bg-red-950/50 p-4 text-sm text-red-200">
          Could not read traffic/budget data from service: {error}
        </Card>
      )}

      {data?.error && (
        <Card className="border-amber-700/70 bg-amber-950/50 p-4 text-sm text-amber-200">
          Traffic monitor status: {data.error}
        </Card>
      )}

      {(budget?.alerts ?? []).map((al) => (
        <Card
          key={al.id}
          className={cn(
            "flex items-center justify-between gap-4 p-3.5 text-sm",
            al.severity === "critical"
              ? "border-red-800/80 bg-red-950/60 text-red-200"
              : "border-amber-700/70 bg-amber-950/50 text-amber-200",
          )}
        >
          <span>{al.message}</span>
          <Btn size="sm" onClick={() => handleAckAlert(al.id)}>
            Dismiss
          </Btn>
        </Card>
      ))}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Downloaded today</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(data.total_rx_today) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">Data received (UTC day)</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Uploaded today</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(data.total_tx_today) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">Data sent (UTC day)</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Total used today</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(totalToday) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">Measured directly by Windows</div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">Global data budget</h2>
            {activeBudget ? (
              <Badge tone={budget.exceeded ? "red" : budget.threshold_reached ? "amber" : "green"}>
                {budget.exceeded ? "Exceeded" : budget.threshold_reached ? "Warning" : `${budget.usage_pct.toFixed(1)}% used`}
              </Badge>
            ) : (
              <Badge tone="slate">Not configured</Badge>
            )}
          </div>

          {activeBudget && budget && (
            <div className="mt-3 space-y-2">
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-zinc-800">
                <div
                  className={cn(
                    "h-full transition-all",
                    budget.exceeded ? "bg-red-500" : budget.threshold_reached ? "bg-amber-500" : "bg-indigo-500",
                  )}
                  style={{ width: `${Math.min(100, budget.usage_pct)}%` }}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
                <span>
                  Consumed: <b className="text-zinc-200">{fmtBytes(budget.consumed_total)}</b> (↓ {fmtBytes(budget.consumed_rx)} · ↑ {fmtBytes(budget.consumed_tx)})
                </span>
                <span>
                  Remaining: <b className="text-zinc-200">{fmtBytes(budget.remaining_bytes)}</b> of {fmtBytes(activeBudget.limit_bytes)}
                </span>
              </div>
            </div>
          )}

          <div className="mt-4 grid gap-3 border-t border-zinc-800 pt-4 sm:grid-cols-4">
            <label className="text-xs text-zinc-400">
              Limit (GB)
              <input
                type="number"
                min={0.1}
                step={0.5}
                value={limitGb}
                onChange={(e) => setLimitGb(e.target.value)}
                className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100"
              />
            </label>
            <label className="text-xs text-zinc-400">
              Period
              <select
                value={period}
                onChange={(e) => setPeriod(e.target.value as BudgetPeriod)}
                className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100"
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </select>
            </label>
            <label className="text-xs text-zinc-400">
              Warn at (%)
              <input
                type="number"
                min={1}
                max={100}
                value={warnPct}
                onChange={(e) => setWarnPct(e.target.value)}
                className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100"
              />
            </label>
            <label className="text-xs text-zinc-400">
              When limit is reached
              <select
                value={action}
                onChange={(e) => setAction(e.target.value as LimitAction)}
                className="mt-1 w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-sm text-zinc-100"
              >
                <option value="notify">Warn me only</option>
                <option value="throttle">Warn me (speed limit soon)</option>
                <option value="block">Block the app</option>
                <option value="block_period">Block until budget resets</option>
              </select>
            </label>
          </div>
          <div className="mt-3 flex justify-end gap-2">
            {activeBudget && (
              <Btn size="sm" onClick={handleClearBudget}>
                Clear budget
              </Btn>
            )}
            <Btn size="sm" variant="primary" disabled={savingBudget} onClick={handleSaveBudget}>
              {savingBudget ? "Saving…" : "Save budget"}
            </Btn>
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">How long it should last</h2>
            <Badge tone={pred?.sufficient_data ? "blue" : "slate"}>{pred?.sufficient_data ? "Estimate" : "Learning"}</Badge>
          </div>
          <dl className="mt-3 space-y-2 text-xs">
            <div className="flex justify-between">
              <dt className="text-zinc-500">Average per hour</dt>
              <dd className="font-mono text-zinc-200">{pred?.sufficient_data ? fmtBytes(pred.avg_hourly_bytes) : "—"}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-zinc-500">Average per day</dt>
              <dd className="font-mono text-zinc-200">{pred?.sufficient_data ? fmtBytes(pred.avg_daily_bytes) : "—"}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-zinc-500">Estimated days left</dt>
              <dd className="font-mono text-zinc-200">
                {pred?.estimated_days_remaining != null ? `${pred.estimated_days_remaining.toFixed(1)} days` : "—"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-zinc-500">May run out around</dt>
              <dd className="text-right font-mono text-zinc-200">
                {pred?.estimated_exhaustion_at ? fmtUnix(pred.estimated_exhaustion_at) : "—"}
              </dd>
            </div>
          </dl>
          <p className="mt-3 border-t border-zinc-800 pt-3 text-[11px] leading-relaxed text-zinc-400">
            {pred?.note ?? "Waiting for service status…"}
          </p>
        </Card>
      </div>

      <Card className="p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-100">Hourly usage today (UTC)</h2>
          <span className="text-xs text-zinc-500">Measured 1-hour buckets</span>
        </div>
        {!data || data.hourly_today.length === 0 ? (
          <div className="mt-3 text-xs text-zinc-500">{loading ? "Loading measured usage…" : "No traffic recorded today yet."}</div>
        ) : (
          <div className="mt-4 flex h-28 items-end gap-1.5">
            {data.hourly_today.map((h) => {
              const total = h.rx_bytes + h.tx_bytes;
              const pct = Math.max(4, Math.round((total / maxHourBytes) * 100));
              const hourLabel = new Date(h.bucket_start * 1000).getUTCHours().toString().padStart(2, "0") + ":00";
              return (
                <div
                  key={h.bucket_start}
                  className="flex flex-1 flex-col items-center gap-1"
                  title={`${hourLabel} UTC · ↓ ${fmtBytes(h.rx_bytes)} · ↑ ${fmtBytes(h.tx_bytes)}`}
                >
                  <div className="w-full rounded-t bg-indigo-500/80" style={{ height: `${pct}%` }} />
                  <span className="text-[10px] text-zinc-500">{hourLabel}</span>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Card>
        <div className="border-b border-zinc-800 px-4 py-3">
          <h2 className="text-sm font-semibold text-zinc-100">Consumption by application</h2>
          <p className="text-xs text-zinc-500">
            Measured from TCP/UDP send &amp; receive events (retransmits excluded). Set optional per-app allocations once a global budget is active.
          </p>
        </div>
        {!data || data.apps.length === 0 ? (
          <Empty>{loading ? "Loading measured usage…" : "No per-application traffic recorded in this window yet."}</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-zinc-950/70 text-xs uppercase tracking-wide text-zinc-400">
                <tr>
                  <th className="px-4 py-2">Application</th>
                  <th className="px-4 py-2 text-right">Download (today)</th>
                  <th className="px-4 py-2 text-right">Upload (today)</th>
                  <th className="px-4 py-2 text-right">Total ({days}d)</th>
                  <th className="px-4 py-2">Allocation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {data.apps.map((a) => {
                  const alloc = allocByKey.get(a.app_key);
                  const canAllocate = !!activeBudget && !a.app_key.startsWith("system:") && !a.app_key.startsWith("pid:");
                  const isEditing = editingApp === a.app_key;
                  return (
                    <tr key={a.app_key} className="align-top hover:bg-zinc-800/40">
                      <td className="px-4 py-2.5">
                        <div className="font-medium text-zinc-100">{appNameForKey(a.app_key)}</div>
                        <div className="max-w-md truncate font-mono text-[11px] text-zinc-500" title={a.app_key}>
                          {a.app_key}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-emerald-300">{fmtBytes(a.rx_today)}</td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-sky-300">{fmtBytes(a.tx_today)}</td>
                      <td className="px-4 py-2.5 text-right font-mono text-xs text-zinc-200">{fmtBytes(a.rx_bytes + a.tx_bytes)}</td>
                      <td className="px-4 py-2.5 text-xs">
                        {isEditing ? (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <input
                              type="number"
                              min={1}
                              value={allocMb}
                              onChange={(e) => setAllocMb(e.target.value)}
                              className="w-20 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-1 text-xs text-zinc-100"
                              placeholder="MB"
                            />
                            <select
                              value={allocAction}
                              onChange={(e) => setAllocAction(e.target.value as LimitAction)}
                              className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-1 text-xs text-zinc-100"
                            >
                              <option value="notify">Notify</option>
                              <option value="block">Block</option>
                              <option value="block_period">Block period</option>
                            </select>
                            <Btn size="sm" variant="primary" onClick={() => handleSaveAlloc(a.app_key)}>
                              Save
                            </Btn>
                            <Btn size="sm" onClick={() => setEditingApp(null)}>
                              Cancel
                            </Btn>
                          </div>
                        ) : alloc ? (
                          <div className="flex items-center gap-2">
                            <Badge tone={alloc.exceeded ? "red" : alloc.threshold_reached ? "amber" : "blue"}>
                              {fmtBytes(alloc.consumed_total)} / {fmtBytes(alloc.allocation.limit_bytes)}
                            </Badge>
                            <button
                              className="text-zinc-400 hover:text-red-300"
                              onClick={() => handleDeleteAlloc(a.app_key)}
                              title="Remove allocation"
                            >
                              ✕
                            </button>
                          </div>
                        ) : canAllocate ? (
                          <button
                            className="text-indigo-400 hover:underline"
                            onClick={() => {
                              setEditingApp(a.app_key);
                              setAllocMb("500");
                              setAllocAction("notify");
                            }}
                          >
                            + Set limit
                          </button>
                        ) : (
                          <span className="text-zinc-600">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
