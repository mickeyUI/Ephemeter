import { useCallback, useEffect, useState } from "react";
import { api, errText } from "@/lib/api";
import { fileName, fmtBytes } from "@/lib/format";
import { useStore } from "@/lib/store";
import type { TrafficSummary } from "@/lib/types";
import { Badge, Btn, Card, Empty, PageHeader } from "@/components/ui";

/**
 * Data Management page displaying real ETW-measured per-application and system
 * traffic totals persisted in SQLite. Shows explicit status/errors instead of
 * simulated numbers when the collector is unavailable.
 */
export function DataManagement() {
  const { snapshot } = useStore();
  const [days, setDays] = useState(7);
  const [data, setData] = useState<TrafficSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const res = await api.getTrafficSummary(days);
      setData(res);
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

  const appNameForKey = (key: string): string => {
    if (key === "system:idle") return "System Idle";
    if (key === "system:kernel") return "System (Kernel)";
    if (key.startsWith("pid:")) return `PID ${key.slice(4)} (path unavailable)`;
    const match = snapshot?.applications.find((a) => a.id === key);
    return match?.display_name ?? fileName(key);
  };

  const totalToday = (data?.total_rx_today ?? 0) + (data?.total_tx_today ?? 0);
  const maxHourBytes = Math.max(1, ...(data?.hourly_today ?? []).map((h) => h.rx_bytes + h.tx_bytes));

  return (
    <div className="space-y-4">
      <PageHeader
        title="Data Management"
        subtitle="Measured per-application network consumption persisted in SQLite via Windows ETW."
        right={
          <div className="flex items-center gap-2">
            {data?.active ? (
              <Badge tone="green">ETW active</Badge>
            ) : (
              <Badge tone="amber">ETW inactive</Badge>
            )}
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
          Could not read traffic summary from service: {error}
        </Card>
      )}

      {data?.error && (
        <Card className="border-amber-700/70 bg-amber-950/50 p-4 text-sm text-amber-200">
          Traffic monitor status: {data.error}
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Downloaded today (UTC)</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(data.total_rx_today) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">Measured inbound payload</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Uploaded today (UTC)</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(data.total_tx_today) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">Measured outbound payload</div>
        </Card>
        <Card className="p-4">
          <div className="text-xs font-medium uppercase tracking-wide text-zinc-400">Total today (UTC)</div>
          <div className="mt-1 text-2xl font-semibold text-zinc-100">{data ? fmtBytes(totalToday) : "–"}</div>
          <div className="mt-1 text-xs text-zinc-500">{data?.method ?? "Awaiting service"}</div>
        </Card>
      </div>

      <Card className="p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-zinc-100">Hourly usage today (UTC)</h2>
          <span className="text-xs text-zinc-500">Measured 1-hour buckets</span>
        </div>
        {(!data || data.hourly_today.length === 0) ? (
          <div className="mt-3 text-xs text-zinc-500">
            {loading ? "Loading measured usage…" : "No traffic recorded today yet."}
          </div>
        ) : (
          <div className="mt-4 flex h-28 items-end gap-1.5">
            {data.hourly_today.map((h) => {
              const total = h.rx_bytes + h.tx_bytes;
              const pct = Math.max(4, Math.round((total / maxHourBytes) * 100));
              const hourLabel = new Date(h.bucket_start * 1000).getUTCHours().toString().padStart(2, "0") + ":00";
              return (
                <div key={h.bucket_start} className="flex flex-1 flex-col items-center gap-1" title={`${hourLabel} UTC · ↓ ${fmtBytes(h.rx_bytes)} · ↑ ${fmtBytes(h.tx_bytes)}`}>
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
            Measured from TCP/UDP send &amp; receive events (retransmits excluded). Budgets &amp; predictions will build on this data in the next stage.
          </p>
        </div>
        {(!data || data.apps.length === 0) ? (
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
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {data.apps.map((a) => (
                  <tr key={a.app_key} className="hover:bg-zinc-800/40">
                    <td className="px-4 py-2.5">
                      <div className="font-medium text-zinc-100">{appNameForKey(a.app_key)}</div>
                      <div className="max-w-md truncate font-mono text-[11px] text-zinc-500" title={a.app_key}>
                        {a.app_key}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs text-emerald-300">{fmtBytes(a.rx_today)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs text-sky-300">{fmtBytes(a.tx_today)}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs text-zinc-200">{fmtBytes(a.rx_bytes + a.tx_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
