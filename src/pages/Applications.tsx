import { Fragment, useMemo, useState } from "react";
import { useStore } from "@/lib/store";
import type { Application } from "@/lib/types";
import { dirName, fileName, fileTimeToDate, fmtDate, fmtUnix } from "@/lib/format";
import { Badge, Btn, Card, Empty, PageHeader } from "@/components/ui";
import { BlockDialog } from "@/components/BlockDialog";
import { cn } from "@/utils/cn";

type Filter = "all" | "allowed" | "blocked" | "active";

function StatusCell({ app, now }: { app: Application; now: number }) {
  const r = app.rule;
  const remaining = r?.pending_until ? Math.max(0, r.pending_until - Math.floor(now / 1000)) : null;
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-1.5">
        {app.status === "blocked" && <Badge tone="red">Blocked</Badge>}
        {app.status === "allowed" && <Badge tone="green">Allowed</Badge>}
        {app.status === "unknown" && <Badge tone="amber" title="The NetControl service is not reachable, so the real state is unknown.">Unknown</Badge>}
        {app.uses_network && <Badge tone="blue">{app.established_count} active</Badge>}
        {r && !r.enforced && <Badge tone="amber" title="Rule is stored but WFP filters are missing">not enforced</Badge>}
        {remaining !== null && <Badge tone="amber">probation {remaining}s</Badge>}
      </div>
      {r && (
        <div className="text-xs text-slate-500">
          Rule applied {fmtUnix(r.created_at)}
          {r.parent_path && <span> · child of {fileName(r.parent_path)}</span>}
        </div>
      )}
    </div>
  );
}

export function Applications() {
  const { snapshot, busyApp, unblock, confirm, now, refresh } = useStore();
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [toBlock, setToBlock] = useState<Application | null>(null);

  const apps = snapshot?.applications ?? [];
  const counts = useMemo(
    () => ({
      all: apps.length,
      allowed: apps.filter((a) => a.status === "allowed").length,
      blocked: apps.filter((a) => a.status === "blocked").length,
      active: apps.filter((a) => a.uses_network).length,
    }),
    [apps],
  );

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return apps.filter((a) => {
      if (filter === "allowed" && a.status !== "allowed") return false;
      if (filter === "blocked" && a.status !== "blocked") return false;
      if (filter === "active" && !a.uses_network) return false;
      if (!needle) return true;
      return (
        a.display_name.toLowerCase().includes(needle) ||
        a.name.toLowerCase().includes(needle) ||
        (a.exe_path ?? "").toLowerCase().includes(needle) ||
        a.pids.some((p) => String(p) === needle)
      );
    });
  }, [apps, q, filter]);

  const tabs: { id: Filter; label: string }[] = [
    { id: "all", label: "All" },
    { id: "allowed", label: "Allowed" },
    { id: "blocked", label: "Blocked" },
    { id: "active", label: "Using the network" },
  ];

  return (
    <div>
      <PageHeader
        title="Applications"
        subtitle="Running programs grouped by executable. Blocking applies to the executable, not to a PID or process name."
        right={<Btn onClick={refresh}>Refresh</Btn>}
      />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-3">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search name, path or PID…"
            className="w-72 rounded-md border border-slate-300 px-3 py-1.5 text-sm outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
          />
          <div className="flex gap-1">
            {tabs.map((t) => (
              <button
                key={t.id}
                onClick={() => setFilter(t.id)}
                className={cn(
                  "rounded-md px-3 py-1.5 text-sm font-medium",
                  filter === t.id ? "bg-indigo-600 text-white" : "text-slate-600 hover:bg-slate-100",
                )}
              >
                {t.label} <span className={cn("ml-1 text-xs", filter === t.id ? "text-indigo-100" : "text-slate-400")}>{counts[t.id]}</span>
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="w-8 px-3 py-2" />
                <th className="px-3 py-2">Application</th>
                <th className="px-3 py-2">PID</th>
                <th className="px-3 py-2">Executable</th>
                <th className="px-3 py-2">Network status</th>
                <th className="px-3 py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rows.map((a) => {
                const open = expanded === a.id;
                const busy = busyApp === a.id;
                const pending = a.rule?.pending_until != null;
                return (
                  <Fragment key={a.id}>
                    <tr className={cn("align-top hover:bg-slate-50", a.status === "blocked" && "bg-red-50/30")}>
                      <td className="px-3 py-2.5">
                        <button className="text-slate-400 hover:text-slate-700" onClick={() => setExpanded(open ? null : a.id)} aria-label="Details">
                          {open ? "▾" : "▸"}
                        </button>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="font-medium text-slate-900">{a.display_name}</div>
                        <div className="text-xs text-slate-500">
                          {a.name}
                          {a.running ? ` · ${a.process_count} process${a.process_count === 1 ? "" : "es"}` : " · not running"}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-xs text-slate-600">
                        {a.pids.length === 0 ? "—" : a.pids.slice(0, 3).join(", ") + (a.pids.length > 3 ? ` +${a.pids.length - 3}` : "")}
                      </td>
                      <td className="max-w-xs px-3 py-2.5">
                        {a.exe_path ? (
                          <div title={a.exe_path} className="truncate font-mono text-xs text-slate-600">
                            {a.exe_path}
                          </div>
                        ) : (
                          <Badge tone="slate" title="Windows denied access to this process's image path (protected or elevated process).">
                            path not accessible
                          </Badge>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusCell app={a} now={now} />
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <div className="flex justify-end gap-2">
                          {pending && (
                            <Btn size="sm" variant="success" disabled={busy} onClick={() => confirm(a)}>
                              Keep rule
                            </Btn>
                          )}
                          {a.status === "blocked" ? (
                            <Btn size="sm" disabled={busy} onClick={() => unblock(a)}>
                              {busy ? "Working…" : pending ? "Undo" : "Unblock"}
                            </Btn>
                          ) : (
                            <Btn
                              size="sm"
                              variant="danger"
                              disabled={busy || !a.can_block || a.status === "unknown"}
                              title={a.cannot_block_reason ?? (a.status === "unknown" ? "NetControl service is not running" : "Block network access")}
                              onClick={() => setToBlock(a)}
                            >
                              Block
                            </Btn>
                          )}
                        </div>
                        {!a.can_block && a.status !== "blocked" && (
                          <div className="mt-1 max-w-[16rem] text-right text-[11px] leading-tight text-slate-400">{a.cannot_block_reason}</div>
                        )}
                      </td>
                    </tr>
                    {open && (
                      <tr className="bg-slate-50">
                        <td />
                        <td colSpan={5} className="px-3 pb-4 pt-1">
                          <div className="mb-2 text-xs text-slate-500">
                            Folder: <span className="font-mono">{dirName(a.exe_path) || "—"}</span> · Connections: {a.established_count} established, {a.listening_count}{" "}
                            listening/bound
                          </div>
                          {a.processes.length === 0 ? (
                            <div className="text-xs text-slate-500">No running processes. The rule stays active for future launches.</div>
                          ) : (
                            <table className="w-full text-xs">
                              <thead className="text-slate-500">
                                <tr>
                                  <th className="py-1 pr-4 text-left font-medium">PID</th>
                                  <th className="py-1 pr-4 text-left font-medium">Parent PID</th>
                                  <th className="py-1 pr-4 text-left font-medium">Started (identity)</th>
                                  <th className="py-1 text-left font-medium">Name</th>
                                </tr>
                              </thead>
                              <tbody className="font-mono text-slate-700">
                                {a.processes.map((p) => (
                                  <tr key={`${p.pid}:${p.start_time}`}>
                                    <td className="py-0.5 pr-4">{p.pid}</td>
                                    <td className="py-0.5 pr-4">{p.ppid}</td>
                                    <td className="py-0.5 pr-4">{fmtDate(fileTimeToDate(p.start_time))}</td>
                                    <td className="py-0.5">{p.name}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {rows.length === 0 && <Empty>{apps.length === 0 ? "Waiting for the first process scan…" : "No applications match the current filter."}</Empty>}
        </div>
      </Card>
      {toBlock && <BlockDialog app={toBlock} onClose={() => setToBlock(null)} />}
    </div>
  );
}
