import { useState } from "react";
import { StoreProvider, useStore } from "@/lib/store";
import { isDesktop } from "@/lib/api";
import { Dashboard } from "@/pages/Dashboard";
import { Applications } from "@/pages/Applications";
import { Activity } from "@/pages/Activity";
import { Settings } from "@/pages/Settings";
import { Badge, Btn } from "@/components/ui";
import { cn } from "@/utils/cn";

type Page = "dashboard" | "apps" | "activity" | "settings";

const NAV: { id: Page; label: string; icon: string }[] = [
  { id: "dashboard", label: "Dashboard", icon: "◧" },
  { id: "apps", label: "Applications", icon: "▦" },
  { id: "activity", label: "Network activity", icon: "⇅" },
  { id: "settings", label: "Settings", icon: "⚙" },
];

function Banners() {
  const { snapshot, lastBlock, dismissLastBlock, confirm, unblock, now, installService } = useStore();
  const pending = (snapshot?.applications ?? []).filter((a) => a.rule && !a.rule.parent_path && a.rule.pending_until);
  const svc = snapshot?.service;
  return (
    <div className="space-y-2 px-6 pt-4">
      {svc?.state === "not_running" && (
        <div className="flex items-center justify-between gap-4 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          <div>
            <b>Administrator rights required for blocking.</b> {svc.message}
          </div>
          <Btn variant="primary" size="sm" onClick={installService}>
            Install / start service
          </Btn>
        </div>
      )}
      {svc?.status && (!svc.status.wfp_ready || !svc.status.elevated) && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          The service is running but cannot use Windows Filtering Platform: {svc.status.engine_error ?? "it is not elevated"}.
        </div>
      )}
      {pending.map((a) => {
        const left = Math.max(0, (a.rule!.pending_until ?? 0) - Math.floor(now / 1000));
        return (
          <div key={a.id} className="flex items-center justify-between gap-4 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900">
            <div>
              <b>{a.display_name}</b> is blocked on probation - it will be <b>rolled back in {left}s</b> unless you keep the rule. Check that everything still works.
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
        <div className="flex items-start justify-between gap-4 rounded-lg border border-slate-200 bg-white px-4 py-3 text-sm text-slate-700">
          <div>
            <b>{lastBlock.app}</b>: {lastBlock.result.terminated_connections} existing TCP connection(s) reset
            {lastBlock.result.failed_terminations > 0 && <>, {lastBlock.result.failed_terminations} could not be reset</>}.{" "}
            {lastBlock.result.remaining_established === 0 && lastBlock.result.remaining_ipv6 === 0 ? (
              <span className="text-emerald-700">No established connections remain.</span>
            ) : (
              <span className="text-amber-700">
                {lastBlock.result.remaining_established + lastBlock.result.remaining_ipv6} established connection(s) still listed ({lastBlock.result.remaining_ipv6} IPv6) - they are
                being cut by Windows and should disappear shortly.
              </span>
            )}
            {lastBlock.result.warnings.map((w, i) => (
              <div key={i} className="text-xs text-slate-500">
                {w}
              </div>
            ))}
          </div>
          <button className="text-slate-400 hover:text-slate-700" onClick={dismissLastBlock}>
            ✕
          </button>
        </div>
      )}
    </div>
  );
}

function Toasts() {
  const { toasts, dismissToast } = useStore();
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-96 flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className={cn(
            "pointer-events-auto flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm shadow-lg",
            t.kind === "error" && "border-red-200 bg-red-50 text-red-800",
            t.kind === "success" && "border-emerald-200 bg-emerald-50 text-emerald-800",
            t.kind === "info" && "border-sky-200 bg-sky-50 text-sky-800",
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

function Shell() {
  const [page, setPage] = useState<Page>("dashboard");
  const { snapshot, loading } = useStore();
  const svcOk = snapshot?.service.state === "running";

  return (
    <div className="flex h-screen bg-slate-100 text-slate-800">
      <aside className="flex w-56 shrink-0 flex-col bg-slate-900 text-slate-300">
        <div className="px-5 py-5">
          <div className="text-lg font-semibold tracking-tight text-white">NetControl</div>
          <div className="text-xs text-slate-500">Milestone 1</div>
        </div>
        <nav className="flex-1 space-y-0.5 px-2">
          {NAV.map((n) => (
            <button
              key={n.id}
              onClick={() => setPage(n.id)}
              className={cn(
                "flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm",
                page === n.id ? "bg-slate-800 text-white" : "hover:bg-slate-800/60",
              )}
            >
              <span className="w-4 text-center text-slate-400">{n.icon}</span>
              {n.label}
              {n.id === "apps" && snapshot && snapshot.stats.blocked_apps > 0 && (
                <span className="ml-auto rounded bg-red-600 px-1.5 text-[11px] text-white">{snapshot.stats.blocked_apps}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="border-t border-slate-800 px-5 py-4 text-xs">
          <div className="flex items-center gap-2">
            <span className={cn("h-2 w-2 rounded-full", svcOk ? "bg-emerald-500" : "bg-red-500")} />
            {svcOk ? "Service running" : "Service not running"}
          </div>
        </div>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col overflow-auto">
        <Banners />
        <div className="flex-1 p-6">
          {loading && <div className="text-sm text-slate-500">Scanning processes and connections…</div>}
          {!loading && page === "dashboard" && <Dashboard goto={(p) => setPage(p)} />}
          {!loading && page === "apps" && <Applications />}
          {!loading && page === "activity" && <Activity />}
          {!loading && page === "settings" && <Settings />}
        </div>
      </main>
      <Toasts />
    </div>
  );
}

function NotDesktop() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 p-8">
      <div className="max-w-xl rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
        <div className="mb-2 flex items-center gap-3">
          <h1 className="text-xl font-semibold text-slate-900">NetControl</h1>
          <Badge tone="amber">desktop shell not detected</Badge>
        </div>
        <p className="text-sm text-slate-600">
          This page is the NetControl user interface, but it is running in a plain web browser. NetControl reads processes and connections and manages Windows Filtering Platform
          rules through its Rust backend, which only exists inside the Tauri desktop app on Windows 10/11.
        </p>
        <p className="mt-3 text-sm text-slate-600">
          To avoid showing fake data, nothing is displayed here. Build and start the desktop application:
        </p>
        <pre className="mt-3 overflow-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100">{`npm install
cd src-tauri && cargo build -p netcontrol-service   # builds netcontrol-svc.exe
cd .. && npx tauri dev                              # builds + launches the UI`}</pre>
        <p className="mt-3 text-xs text-slate-500">See README.md for permissions, service installation and recovery instructions.</p>
      </div>
    </div>
  );
}

export default function App() {
  if (!isDesktop()) return <NotDesktop />;
  return (
    <StoreProvider>
      <Shell />
    </StoreProvider>
  );
}
