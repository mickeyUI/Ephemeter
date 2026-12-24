import { useStore } from "@/lib/store";
import { Badge, Btn, Card, PageHeader } from "@/components/ui";
import { cn } from "@/utils/cn";

function Stat({ label, value, hint, tone }: { label: string; value: number | string; hint?: string; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className={cn("mt-1 text-3xl font-semibold text-slate-900", tone)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </Card>
  );
}

const PROTECTION = {
  ok: { label: "Rules enforced", tone: "green" as const, dot: "bg-emerald-500" },
  no_rules: { label: "No blocks configured", tone: "slate" as const, dot: "bg-slate-400" },
  degraded: { label: "Degraded", tone: "amber" as const, dot: "bg-amber-500" },
  service_down: { label: "Service not running", tone: "red" as const, dot: "bg-red-500" },
};

export function Dashboard({ goto }: { goto: (p: "apps" | "settings") => void }) {
  const { snapshot, events, installService, refresh } = useStore();
  const s = snapshot?.stats;
  const p = s ? PROTECTION[s.protection] : null;
  const svc = snapshot?.service;

  return (
    <div>
      <PageHeader title="Dashboard" subtitle="Overview of what is running and what NetControl is enforcing." right={<Btn onClick={refresh}>Refresh</Btn>} />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Running applications" value={s?.running_apps ?? "–"} hint="Distinct executables" />
        <Stat label="Blocked applications" value={s?.blocked_apps ?? "–"} tone={s && s.blocked_apps > 0 ? "text-red-600" : ""} hint="Active NetControl rules" />
        <Stat label="Active connections" value={s?.established_connections ?? "–"} hint="TCP established" />
        <Stat label="Listening / bound sockets" value={s?.listening_sockets ?? "–"} hint={`${s?.total_sockets ?? "–"} sockets in total`} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Network protection status</h2>
            {p && <Badge tone={p.tone}>{p.label}</Badge>}
          </div>
          {p && s && (
            <div className="mt-3 flex items-start gap-3">
              <span className={cn("mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full", p.dot)} />
              <div className="text-sm text-slate-700">
                {s.protection_detail}
                {s.protection === "service_down" && (
                  <div className="mt-3 flex gap-2">
                    <Btn variant="primary" size="sm" onClick={installService}>
                      Install / start service (admin)
                    </Btn>
                  </div>
                )}
              </div>
            </div>
          )}
          {svc?.status && (
            <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-1 border-t border-slate-100 pt-3 text-xs text-slate-600 sm:grid-cols-4">
              <div>
                <dt className="text-slate-400">Service</dt>
                <dd>v{svc.status.version} · {svc.status.elevated ? "elevated" : "NOT elevated"}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Filtering engine</dt>
                <dd>{svc.status.wfp_ready ? "ready" : "unavailable"}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Rules / WFP filters</dt>
                <dd>{svc.status.rule_count} / {svc.status.filter_count}</dd>
              </div>
              <div>
                <dt className="text-slate-400">UI privileges</dt>
                <dd>{svc.ui_elevated ? "administrator" : "standard user"}</dd>
              </div>
            </dl>
          )}
          {svc?.status?.engine_error && <div className="mt-3 rounded bg-red-50 p-2 text-xs text-red-700">{svc.status.engine_error}</div>}
          <div className="mt-4 text-xs text-slate-500">
            This status reflects the Windows Filtering Platform state reported by the service, not a UI toggle.{" "}
            <button className="text-indigo-600 hover:underline" onClick={() => goto("apps")}>
              Manage applications →
            </button>
          </div>
        </Card>

        <Card className="p-5">
          <h2 className="text-sm font-semibold text-slate-900">Process activity</h2>
          <p className="mt-0.5 text-xs text-slate-500">Starts and exits detected by identity (PID + creation time).</p>
          <ul className="mt-3 max-h-56 space-y-1 overflow-auto text-xs">
            {events.length === 0 && <li className="text-slate-400">No changes since NetControl started.</li>}
            {events.slice(0, 40).map((e) => (
              <li key={e.id} className="flex items-center gap-2">
                <span className={cn("h-1.5 w-1.5 rounded-full", e.kind === "started" ? "bg-emerald-500" : "bg-slate-400")} />
                <span className="font-medium text-slate-700">{e.name}</span>
                <span className="text-slate-400">{e.pid}</span>
                <span className="ml-auto text-slate-400">{e.kind === "started" ? "started" : "exited"} {new Date(e.at).toLocaleTimeString()}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      {snapshot && snapshot.errors.length > 0 && (
        <Card className="mt-4 border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
          {snapshot.errors.map((e, i) => (
            <div key={i}>{e}</div>
          ))}
        </Card>
      )}
    </div>
  );
}
