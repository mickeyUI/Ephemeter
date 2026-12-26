import { useCallback, useEffect, useState } from "react";
import { api, errText } from "@/lib/api";
import { fileName, fmtUnix } from "@/lib/format";
import { useStore } from "@/lib/store";
import type { DomainAction, ForegroundApp, OperatingMode, PolicyConfig, PolicyState } from "@/lib/types";
import { Badge, Btn, Card, Empty, PageHeader } from "@/components/ui";
import { cn } from "@/utils/cn";

const MODES: { id: OperatingMode; name: string; summary: string }[] = [
  {
    id: "ultimate_lockdown",
    name: "Ultimate Lockdown",
    summary: "Default-deny. Only explicitly allowed apps and domains can connect; background connections restricted.",
  },
  {
    id: "controlled",
    name: "Controlled",
    summary: "Standard mode. Apps follow explicit permissions, domain rules, and optional data allocations.",
  },
  {
    id: "auto",
    name: "Auto",
    summary: "Monitor permitted apps, alert on unusually high rolling usage spikes, and intervene per rules.",
  },
  {
    id: "custom",
    name: "Custom",
    summary: "Combine application permissions, domain filters, budgets, and foreground-only rules freely.",
  },
];

/**
 * Policies page managing operating modes, global kill switch intent,
 * default-deny, domain allow/block rules, and live foreground-window tracking.
 */
export function Policies() {
  const { snapshot, notify } = useStore();
  const [state, setState] = useState<PolicyState | null>(null);
  const [fg, setFg] = useState<ForegroundApp | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Domain rule form state
  const [domainInput, setDomainInput] = useState("");
  const [domainAction, setDomainAction] = useState<DomainAction>("block");
  const [domainApp, setDomainApp] = useState("");
  const [domainMins, setDomainMins] = useState("");

  // Exempt app input
  const [exemptInput, setExemptInput] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await api.getPolicyState();
      setState(res);
      setError(null);
    } catch (e) {
      setError(errText(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Poll the active focused window from the interactive desktop session.
  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const res = await api.getForegroundApp();
        if (active) setFg(res);
      } catch {
        // Ignore transient foreground query errors.
      }
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  const saveConfig = async (next: PolicyConfig, msg?: string) => {
    setSaving(true);
    try {
      const res = await api.setPolicyConfig(next);
      setState(res);
      if (msg) notify("success", msg);
    } catch (e) {
      notify("error", errText(e));
    } finally {
      setSaving(false);
    }
  };

  const handleAddDomain = async () => {
    const clean = domainInput.trim();
    if (!clean) {
      notify("error", "Enter a domain name (e.g. example.com).");
      return;
    }
    const mins = domainMins.trim() ? Math.max(1, Number(domainMins) || 0) : null;
    try {
      const res = await api.addDomainRule(domainApp || null, clean, domainAction, mins);
      setState(res);
      setDomainInput("");
      setDomainMins("");
      notify("success", `Domain rule added for ${clean}.`);
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const handleDeleteDomain = async (id: number) => {
    try {
      const res = await api.deleteDomainRule(id);
      setState(res);
      notify("info", "Domain rule removed.");
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const cfg = state?.config;
  const knownApps = (snapshot?.applications ?? []).filter((a) => a.exe_path);

  return (
    <div className="space-y-4">
      <PageHeader
        title="Policies"
        subtitle="Central policy engine configuration: operating modes, domain rules, and foreground-only tracking."
        right={
          cfg && (
            <Badge tone={cfg.kill_switch ? "red" : "green"}>
              {cfg.kill_switch ? "Kill switch intent ON" : `Mode: ${cfg.mode.replace("_", " ")}`}
            </Badge>
          )
        }
      />

      {error && (
        <Card className="border-red-800/70 bg-red-950/50 p-4 text-sm text-red-200">
          Could not load policies from service: {error}
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {MODES.map((m) => {
          const active = cfg?.mode === m.id;
          return (
            <button
              key={m.id}
              disabled={!cfg || saving}
              onClick={() => cfg && saveConfig({ ...cfg, mode: m.id }, `Operating mode switched to ${m.name}.`)}
              className={cn(
                "rounded-lg border p-5 text-left transition-colors disabled:opacity-60",
                active
                  ? "border-indigo-500 bg-indigo-950/30"
                  : "border-zinc-800 bg-zinc-900/90 hover:border-zinc-700",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-zinc-100">{m.name}</h2>
                {active ? <Badge tone="blue">Active</Badge> : <Badge tone="slate">Select</Badge>}
              </div>
              <p className="mt-2 text-xs text-zinc-400">{m.summary}</p>
            </button>
          );
        })}
      </div>

      {cfg && (
        <Card className="p-5 space-y-3">
          <h2 className="text-sm font-semibold text-zinc-100">Global controls</h2>
          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>
              Global internet kill switch (policy flag)
              <span className="block text-xs text-zinc-500">
                Marks global policy as blocked in the central engine. Use Settings → Remove all Ephemeter rules for emergency recovery.
              </span>
            </span>
            <input
              type="checkbox"
              checked={cfg.kill_switch}
              disabled={saving}
              onChange={(e) => saveConfig({ ...cfg, kill_switch: e.target.checked }, e.target.checked ? "Kill switch flag enabled." : "Kill switch flag cleared.")}
            />
          </label>
          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>
              Default-deny policy
              <span className="block text-xs text-zinc-500">Block applications that are not explicitly allowed when evaluated by the policy engine.</span>
            </span>
            <input
              type="checkbox"
              checked={cfg.default_deny}
              disabled={saving}
              onChange={(e) => saveConfig({ ...cfg, default_deny: e.target.checked }, "Default-deny setting saved.")}
            />
          </label>
          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>
              Auto mode spike threshold (MB / hour)
              <span className="block text-xs text-zinc-500">Rolling hourly threshold used for Auto mode anomaly alerts.</span>
            </span>
            <input
              type="number"
              min={10}
              className="w-28 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-sm text-zinc-100"
              value={cfg.auto_alert_mb_per_hour}
              onChange={(e) => saveConfig({ ...cfg, auto_alert_mb_per_hour: Math.max(10, Number(e.target.value) || 500) })}
            />
          </label>
        </Card>
      )}

      {cfg && (
        <Card className="p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Foreground-only network access</h2>
              <p className="text-xs text-zinc-500">Live active window detection runs in the UI session (Session-0 services cannot read desktop focus).</p>
            </div>
            <Badge tone={cfg.foreground.enabled ? (cfg.foreground.monitoring_only ? "blue" : "amber") : "slate"}>
              {cfg.foreground.enabled ? (cfg.foreground.monitoring_only ? "Monitoring only" : "Enforcing") : "Disabled"}
            </Badge>
          </div>

          <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-300">
            <span className="text-zinc-500">Currently focused window:</span>{" "}
            {fg?.exe_path ? (
              <span className="font-mono text-zinc-100">
                {fileName(fg.exe_path)} (PID {fg.pid}){fg.window_title ? ` — ${fg.window_title}` : ""}
              </span>
            ) : (
              <span className="text-zinc-500">Unavailable</span>
            )}
          </div>

          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>Enable foreground-only policy</span>
            <input
              type="checkbox"
              checked={cfg.foreground.enabled}
              onChange={(e) => saveConfig({ ...cfg, foreground: { ...cfg.foreground, enabled: e.target.checked } })}
            />
          </label>
          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>
              Monitoring-only mode
              <span className="block text-xs text-zinc-500">Track focused apps without suspending background network traffic.</span>
            </span>
            <input
              type="checkbox"
              checked={cfg.foreground.monitoring_only}
              onChange={(e) => saveConfig({ ...cfg, foreground: { ...cfg.foreground, monitoring_only: e.target.checked } })}
            />
          </label>
          <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
            <span>Switching grace period (seconds)</span>
            <input
              type="number"
              min={0}
              max={300}
              className="w-24 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-sm text-zinc-100"
              value={cfg.foreground.grace_secs}
              onChange={(e) => saveConfig({ ...cfg, foreground: { ...cfg.foreground, grace_secs: Math.max(0, Math.min(300, Number(e.target.value) || 0)) } })}
            />
          </label>

          <div className="border-t border-zinc-800 pt-3">
            <div className="text-xs font-medium text-zinc-400">Exempt applications</div>
            <div className="mt-2 flex gap-2">
              <input
                value={exemptInput}
                onChange={(e) => setExemptInput(e.target.value)}
                placeholder="Executable path (e.g. C:\Apps\Music.exe)"
                className="flex-1 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
              />
              <Btn
                size="sm"
                onClick={() => {
                  const p = exemptInput.trim();
                  if (!p || cfg.foreground.exempt_apps.includes(p)) return;
                  saveConfig({ ...cfg, foreground: { ...cfg.foreground, exempt_apps: [...cfg.foreground.exempt_apps, p] } });
                  setExemptInput("");
                }}
              >
                Add
              </Btn>
            </div>
            {cfg.foreground.exempt_apps.length > 0 && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {cfg.foreground.exempt_apps.map((p) => (
                  <Badge key={p} tone="slate">
                    <span className="max-w-xs truncate font-mono">{p}</span>
                    <button
                      className="ml-1 text-zinc-400 hover:text-red-300"
                      onClick={() =>
                        saveConfig({
                          ...cfg,
                          foreground: { ...cfg.foreground, exempt_apps: cfg.foreground.exempt_apps.filter((x) => x !== p) },
                        })
                      }
                    >
                      ✕
                    </button>
                  </Badge>
                ))}
              </div>
            )}
          </div>
        </Card>
      )}

      <Card>
        <div className="border-b border-zinc-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-zinc-100">Domain rules</h2>
          <p className="mt-0.5 text-xs text-zinc-500">
            {state?.domain_note ?? "Domain rules are stored and evaluated by the central policy engine."}
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <input
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Domain (e.g. tracker.example.com)"
              className="w-64 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
            />
            <select
              value={domainAction}
              onChange={(e) => setDomainAction(e.target.value as DomainAction)}
              className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
            >
              <option value="block">Block</option>
              <option value="allow">Allow</option>
            </select>
            <select
              value={domainApp}
              onChange={(e) => setDomainApp(e.target.value)}
              className="max-w-xs rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
            >
              <option value="">All applications (global)</option>
              {knownApps.map((a) => (
                <option key={a.id} value={a.exe_path ?? ""}>
                  {a.display_name} ({a.name})
                </option>
              ))}
            </select>
            <input
              type="number"
              min={1}
              value={domainMins}
              onChange={(e) => setDomainMins(e.target.value)}
              placeholder="Temp mins (optional)"
              className="w-36 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
            />
            <Btn size="sm" variant="primary" onClick={handleAddDomain}>
              Add rule
            </Btn>
          </div>
        </div>

        {!state || state.domain_rules.length === 0 ? (
          <Empty>No domain rules configured yet.</Empty>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="bg-zinc-950/70 uppercase tracking-wide text-zinc-400">
              <tr>
                <th className="px-4 py-2">Domain</th>
                <th className="px-4 py-2">Action</th>
                <th className="px-4 py-2">Scope</th>
                <th className="px-4 py-2">Expires</th>
                <th className="px-4 py-2 text-right">Remove</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {state.domain_rules.map((r) => (
                <tr key={r.id} className="hover:bg-zinc-800/40">
                  <td className="px-4 py-2 font-mono text-zinc-200">{r.domain}</td>
                  <td className="px-4 py-2">
                    <Badge tone={r.action === "allow" ? "green" : "red"}>{r.action}</Badge>
                  </td>
                  <td className="px-4 py-2 font-mono text-zinc-400">{r.app_key ? fileName(r.app_key) : "Global"}</td>
                  <td className="px-4 py-2 text-zinc-400">{r.expires_at ? fmtUnix(r.expires_at) : "Permanent"}</td>
                  <td className="px-4 py-2 text-right">
                    <button className="text-zinc-400 hover:text-red-300" onClick={() => handleDeleteDomain(r.id)}>
                      ✕
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
