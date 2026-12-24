import { useMemo, useState } from "react";
import { useStore } from "@/lib/store";
import type { Connection } from "@/lib/types";
import { Badge, Card, Empty, PageHeader } from "@/components/ui";
import { cn } from "@/utils/cn";

type View = "established" | "listening" | "all";

function kindBadge(c: Connection) {
  switch (c.kind) {
    case "established":
      return <Badge tone="green">ESTABLISHED</Badge>;
    case "listening":
      return <Badge tone="blue">LISTENING</Badge>;
    case "udp_endpoint":
      return <Badge tone="slate" title="UDP is connectionless: Windows only reports the bound local port.">UDP endpoint</Badge>;
    default:
      return <Badge tone="amber">{c.state}</Badge>;
  }
}

export function Activity() {
  const { snapshot } = useStore();
  const [view, setView] = useState<View>("established");
  const [q, setQ] = useState("");

  const groups = useMemo(() => {
    const conns = snapshot?.connections ?? [];
    const needle = q.trim().toLowerCase();
    const map = new Map<string, { name: string; blocked: boolean; items: Connection[] }>();
    for (const c of conns) {
      if (view === "established" && c.kind !== "established") continue;
      if (view === "listening" && c.kind !== "listening" && c.kind !== "udp_endpoint") continue;
      if (needle && !`${c.app_name} ${c.process_name} ${c.remote_addr} ${c.remote_port} ${c.pid}`.toLowerCase().includes(needle)) continue;
      const key = c.app_id ?? `pid:${c.pid}:${c.app_name}`;
      const app = snapshot?.applications.find((a) => a.id === c.app_id);
      const g = map.get(key) ?? { name: c.app_name || c.process_name, blocked: app?.status === "blocked", items: [] };
      g.items.push(c);
      map.set(key, g);
    }
    return [...map.entries()].sort((a, b) => a[1].name.toLowerCase().localeCompare(b[1].name.toLowerCase()));
  }, [snapshot, view, q]);

  const total = groups.reduce((n, [, g]) => n + g.items.length, 0);
  const s = snapshot?.stats;

  const tabs: { id: View; label: string; n: number | undefined }[] = [
    { id: "established", label: "Established", n: s?.established_connections },
    { id: "listening", label: "Listening / UDP", n: s ? s.total_sockets - s.established_connections : undefined },
    { id: "all", label: "All sockets", n: s?.total_sockets },
  ];

  return (
    <div>
      <PageHeader
        title="Network activity"
        subtitle="Live socket table from Windows (IP Helper), grouped by application. Shows what is open - not how much data was transferred."
      />
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-3">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter by app, IP, port or PID…"
            className="w-72 rounded-md border border-slate-300 px-3 py-1.5 text-sm outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
          />
          <div className="flex gap-1">
            {tabs.map((t) => (
              <button
                key={t.id}
                onClick={() => setView(t.id)}
                className={cn("rounded-md px-3 py-1.5 text-sm font-medium", view === t.id ? "bg-indigo-600 text-white" : "text-slate-600 hover:bg-slate-100")}
              >
                {t.label} <span className={cn("ml-1 text-xs", view === t.id ? "text-indigo-100" : "text-slate-400")}>{t.n ?? "–"}</span>
              </button>
            ))}
          </div>
          <div className="ml-auto text-xs text-slate-500">{total} shown</div>
        </div>

        {groups.length === 0 ? (
          <Empty>{snapshot ? "No connections match." : "Waiting for the first scan…"}</Empty>
        ) : (
          <div className="divide-y divide-slate-200">
            {groups.map(([key, g]) => (
              <div key={key}>
                <div className="flex items-center gap-2 bg-slate-50 px-4 py-2">
                  <span className="text-sm font-semibold text-slate-900">{g.name}</span>
                  <span className="text-xs text-slate-500">{g.items.length} socket{g.items.length === 1 ? "" : "s"}</span>
                  {g.blocked && <Badge tone="red">Blocked</Badge>}
                </div>
                <table className="w-full text-left text-sm">
                  <thead className="text-xs uppercase tracking-wide text-slate-400">
                    <tr>
                      <th className="px-4 py-1.5 font-medium">Remote IP</th>
                      <th className="px-4 py-1.5 font-medium">Remote port</th>
                      <th className="px-4 py-1.5 font-medium">Protocol</th>
                      <th className="px-4 py-1.5 font-medium">State</th>
                      <th className="px-4 py-1.5 font-medium">Local</th>
                      <th className="px-4 py-1.5 font-medium">PID</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono text-xs text-slate-700">
                    {g.items.map((c, i) => (
                      <tr key={i} className="hover:bg-slate-50">
                        <td className="px-4 py-1.5">{c.remote_addr || <span className="text-slate-400">—</span>}</td>
                        <td className="px-4 py-1.5">{c.kind === "established" || c.kind === "transitional" ? c.remote_port : <span className="text-slate-400">—</span>}</td>
                        <td className="px-4 py-1.5">
                          {c.protocol}
                          {c.ipv6 ? "v6" : "v4"}
                        </td>
                        <td className="px-4 py-1.5 font-sans">{kindBadge(c)}</td>
                        <td className="px-4 py-1.5">
                          {c.local_addr}:{c.local_port}
                        </td>
                        <td className="px-4 py-1.5">{c.pid}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
