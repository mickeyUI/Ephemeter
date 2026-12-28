import { useState } from "react";
import { StoreProvider, useStore } from "@/lib/store";
import { isDesktop } from "@/lib/api";
import { Dashboard } from "@/pages/Dashboard";
import { Applications } from "@/pages/Applications";
import { Activity } from "@/pages/Activity";
import { DataManagement } from "@/pages/DataManagement";
import { Policies } from "@/pages/Policies";
import { Settings } from "@/pages/Settings";
import { Badge, Btn } from "@/components/ui";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { cn } from "@/utils/cn";

type Page = "dashboard" | "apps" | "activity" | "data" | "policies" | "settings";

const NAV: { id: Page; label: string; icon: string }[] = [
  { id: "dashboard", label: "Dashboard", icon: "◧" },
  { id: "apps", label: "Applications", icon: "▦" },
  { id: "activity", label: "Network activity", icon: "⇅" },
  { id: "data", label: "Data management", icon: "◔" },
  { id: "policies", label: "Policies", icon: "◈" },
  { id: "settings", label: "Settings", icon: "⚙" },
];

/**
 * Renders top-of-page status banners for missing service privileges, WFP errors,
 * probation auto-rollback timers, and the most recent block operation summary.
 */
function Banners() {
  const { snapshot, lastBlock, dismissLastBlock, confirm, unblock, now, installService } = useStore();
  const pending = (snapshot?.applications ?? []).filter((a) => a.rule && !a.rule.parent_path && a.rule.pending_until);
  const svc = snapshot?.service;
  return (
    <div className="space-y-2 px-6 pt-4">
      {svc?.state === "not_running" && (
        <div className="flex items-center justify-between gap-4 rounded-lg border border-red-800/70 bg-red-950/60 px-4 py-3 text-sm text-red-200">
          <div>
            <b>Turn on protection to block apps or track usage.</b> {svc.message}
          </div>
          <Btn variant="primary" size="sm" onClick={installService}>
            Enable protection
          </Btn>
        </div>
      )}
      {svc?.status && (!svc.status.wfp_ready || !svc.status.elevated) && (
        <div className="rounded-lg border border-red-800/70 bg-red-950/60 px-4 py-3 text-sm text-red-200">
          The service is running but cannot use Windows Filtering Platform: {svc.status.engine_error ?? "it is not elevated"}.
        </div>
      )}
      {pending.map((a) => {
        const left = Math.max(0, (a.rule!.pending_until ?? 0) - Math.floor(now / 1000));
        return (
          <div key={a.id} className="flex items-center justify-between gap-4 rounded-lg border border-amber-700/70 bg-amber-950/60 px-4 py-3 text-sm text-amber-200">
            <div>
              <b>{a.display_name}</b> is temporarily blocked — it will <b>automatically unblock in {left}s</b> unless you keep it blocked.
            </div>
            <div className="flex shrink-0 gap-2">
              <Btn size="sm" variant="success" onClick={() => confirm(a)}>
                Keep rule
              </Btn>
              <Btn size="sm" onClick={() => unblock(a)}>
                Undo now
              </Btn>
            </div>
          </div>
        );
      })}
      {lastBlock && (
        <div className="flex items-start justify-between gap-4 rounded-lg border border-zinc-800 bg-zinc-900 px-4 py-3 text-sm text-zinc-200">
          <div>
            <b>{lastBlock.app}</b>: {lastBlock.result.terminated_connections} existing TCP connection(s) reset
            {lastBlock.result.failed_terminations > 0 && <>, {lastBlock.result.failed_terminations} could not be reset</>}.{" "}
            {lastBlock.result.remaining_established === 0 && lastBlock.result.remaining_ipv6 === 0 ? (
              <span className="text-emerald-400">No established connections remain.</span>
            ) : (
              <span className="text-amber-300">
                {lastBlock.result.remaining_established + lastBlock.result.remaining_ipv6} established connection(s) still listed ({lastBlock.result.remaining_ipv6} IPv6) - they are
                being cut by Windows and should disappear shortly.
              </span>
            )}
            {lastBlock.result.warnings.map((w, i) => (
              <div key={i} className="text-xs text-zinc-400">
                {w}
              </div>
            ))}
          </div>
          <button className="text-zinc-400 hover:text-zinc-100" onClick={dismissLastBlock}>
            ✕
          </button>
        </div>
      )}
    </div>
  );
}

/** Floating toast notifications rendered at the bottom-right corner. */
function Toasts() {
  const { toasts, dismissToast } = useStore();
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-96 flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className={cn(
            "pointer-events-auto flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm shadow-lg",
            t.kind === "error" && "border-red-800 bg-red-950 text-red-200",
            t.kind === "success" && "border-emerald-800 bg-emerald-950 text-emerald-200",
            t.kind === "info" && "border-sky-800 bg-sky-950 text-sky-200",
          )}
        >
          <span>{t.text}</span>
          <button onClick={() => dismissToast(t.id)} className="opacity-60 hover:opacity-100">
            ✕
          </button>
        </div>
      ))}
    </div>
  );
}

/** Main dark-first desktop shell hosting the 6-page sidebar navigation and views. */
function Shell() {
  const [page, setPage] = useState<Page>("dashboard");
  const { snapshot, loading } = useStore();
  const svcOk = snapshot?.service.state === "running";

  return (
    <div className="flex h-screen bg-zinc-950 text-zinc-200">
      <aside className="flex w-56 shrink-0 flex-col border-r border-zinc-800/80 bg-zinc-950 text-zinc-300">
        <div className="px-5 py-5">
          <div className="text-lg font-semibold tracking-tight text-white">Ephemeter</div>
          <div className="text-xs text-zinc-500">v0.1.0 · Network Control</div>
        </div>
        <nav className="flex-1 space-y-0.5 px-2">
          {NAV.map((n) => (
            <button
              key={n.id}
              onClick={() => setPage(n.id)}
              className={cn(
                "flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm transition-colors",
                page === n.id ? "bg-zinc-800 text-white" : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200",
              )}
            >
              <span className="w-4 text-center text-zinc-500">{n.icon}</span>
              {n.label}
              {n.id === "apps" && snapshot && snapshot.stats.blocked_apps > 0 && (
                <span className="ml-auto rounded bg-red-600 px-1.5 text-[11px] text-white">{snapshot.stats.blocked_apps}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="border-t border-zinc-800/80 px-5 py-4 text-xs text-zinc-400">
          <div className="flex items-center gap-2">
            <span className={cn("h-2 w-2 rounded-full", svcOk ? "bg-emerald-500" : "bg-red-500")} />
            {svcOk ? "Protection active" : "Protection paused"}
          </div>
        </div>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col overflow-auto bg-zinc-950">
        <Banners />
        <div className="flex-1 p-6">
          {loading && <div className="text-sm text-zinc-500">Scanning processes and connections…</div>}
          {!loading && page === "dashboard" && <Dashboard goto={(p) => setPage(p)} />}
          {!loading && page === "apps" && <Applications />}
          {!loading && page === "activity" && <Activity />}
          {!loading && page === "data" && <DataManagement />}
          {!loading && page === "policies" && <Policies />}
          {!loading && page === "settings" && <Settings />}
        </div>
      </main>
      <Toasts />
    </div>
  );
}

/** Fallback screen shown when the UI is opened outside the Tauri desktop shell. */
function NotDesktop() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-zinc-950 p-8">
      <div className="max-w-xl rounded-xl border border-zinc-800 bg-zinc-900 p-8 shadow-xl">
        <div className="mb-2 flex items-center gap-3">
          <h1 className="text-xl font-semibold text-zinc-100">Ephemeter</h1>
          <Badge tone="amber">desktop shell not detected</Badge>
        </div>
        <p className="text-sm text-zinc-400">
          This page is the Ephemeter user interface, but it is running in a plain web browser. Ephemeter reads processes and connections and manages Windows Filtering Platform
          rules through its Rust backend, which only exists inside the Tauri desktop app on Windows 10/11.
        </p>
        <p className="mt-3 text-sm text-zinc-400">
          To avoid showing fake data, nothing is displayed here. Build and start the desktop application:
        </p>
        <pre className="mt-3 overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-200">{`npm install
npm run tauri dev`}</pre>
        <p className="mt-3 text-xs text-zinc-500">See README.md for permissions, service installation and recovery instructions.</p>
      </div>
    </div>
  );
}

/** Root application component guarding access to the Tauri desktop shell. */
export default function App() {
  if (!isDesktop()) return <NotDesktop />;
  return (
    <ErrorBoundary>
      <StoreProvider>
        <Shell />
      </StoreProvider>
    </ErrorBoundary>
  );
}
