import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, errText, isDesktop, onProcessEvents, onSnapshot } from "./api";
import type { Application, BlockResult, ProcessEvents, Settings, Snapshot } from "./types";

export interface Toast {
  id: number;
  kind: "info" | "error" | "success";
  text: string;
}

export interface LogEvent {
  id: number;
  at: number;
  kind: "started" | "terminated";
  name: string;
  pid: number;
  path: string | null;
}

interface Store {
  snapshot: Snapshot | null;
  settings: Settings | null;
  loading: boolean;
  busyApp: string | null;
  toasts: Toast[];
  events: LogEvent[];
  lastBlock: { app: string; result: BlockResult } | null;
  now: number;
  dismissToast: (id: number) => void;
  dismissLastBlock: () => void;
  refresh: () => void;
  block: (app: Application, includeChildren: boolean) => Promise<void>;
  unblock: (app: Application) => Promise<void>;
  confirm: (app: Application) => Promise<void>;
  saveSettings: (s: Settings) => Promise<void>;
  installService: () => Promise<void>;
  recover: () => Promise<void>;
  exportLogs: () => Promise<string | null>;
  notify: (kind: Toast["kind"], text: string) => void;
}

const Ctx = createContext<Store | null>(null);
export const useStore = () => {
  const s = useContext(Ctx);
  if (!s) throw new Error("StoreProvider missing");
  return s;
};

export function StoreProvider({ children }: { children: ReactNode }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [busyApp, setBusyApp] = useState<string | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [lastBlock, setLastBlock] = useState<Store["lastBlock"]>(null);
  const [now, setNow] = useState(() => Date.now());
  const seq = useRef(1);

  const notify = useCallback((kind: Toast["kind"], text: string) => {
    const id = seq.current++;
    setToasts((t) => [...t.slice(-3), { id, kind, text }]);
    if (kind !== "error") setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000);
  }, []);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    if (!isDesktop()) return;
    let un: Array<() => void> = [];
    let cancelled = false;
    (async () => {
      const [a, b] = await Promise.all([
        onSnapshot((s) => setSnapshot(s)),
        onProcessEvents((e: ProcessEvents) => {
          const at = Date.now();
          const rows: LogEvent[] = [
            ...e.started.map((p) => ({ kind: "started" as const, p })),
            ...e.terminated.map((p) => ({ kind: "terminated" as const, p })),
          ].map(({ kind, p }) => ({ id: seq.current++, at, kind, name: p.name, pid: p.pid, path: p.exe_path }));
          setEvents((prev) => [...rows, ...prev].slice(0, 200));
        }),
      ]);
      if (cancelled) {
        a();
        b();
        return;
      }
      un = [a, b];
      try {
        setSnapshot(await api.getSnapshot());
        setSettings(await api.getSettings());
        await api.refreshNow();
      } catch (e) {
        notify("error", errText(e));
      }
    })();
    return () => {
      cancelled = true;
      un.forEach((f) => f());
    };
  }, [notify]);

  const wrap = useCallback(
    async <T,>(appId: string | null, fn: () => Promise<T>): Promise<T | undefined> => {
      setBusyApp(appId);
      try {
        return await fn();
      } catch (e) {
        notify("error", errText(e));
        return undefined;
      } finally {
        setBusyApp(null);
      }
    },
    [notify],
  );

  const value = useMemo<Store>(
    () => ({
      snapshot,
      settings,
      loading: isDesktop() && snapshot === null,
      busyApp,
      toasts,
      events,
      lastBlock,
      now,
      notify,
      dismissToast: (id) => setToasts((t) => t.filter((x) => x.id !== id)),
      dismissLastBlock: () => setLastBlock(null),
      refresh: () => void api.refreshNow().catch((e) => notify("error", errText(e))),
      block: async (app, includeChildren) => {
        const r = await wrap(app.id, () => api.blockApplication(app.id, includeChildren));
        if (r) {
          setLastBlock({ app: app.display_name, result: r });
          notify("success", `${app.display_name} is now blocked.`);
        }
      },
      unblock: async (app) => {
        const r = await wrap(app.id, async () => {
          await api.unblockApplication(app.id);
          return true;
        });
        if (r) notify("success", `Network access restored for ${app.display_name}.`);
      },
      confirm: async (app) => {
        const r = await wrap(app.id, async () => {
          await api.confirmRule(app.id);
          return true;
        });
        if (r) notify("success", `Rule for ${app.display_name} is now permanent.`);
      },
      saveSettings: async (s) => {
        const r = await wrap(null, () => api.setSettings(s));
        if (r) {
          setSettings(r);
          notify("success", "Settings saved.");
        }
      },
      installService: async () => {
        const r = await wrap(null, () => api.installService());
        if (r) notify("info", r);
      },
      recover: async () => {
        const r = await wrap(null, () => api.recoverNow());
        if (r) notify("success", r);
      },
      exportLogs: async () => {
        const r = await wrap(null, () => api.exportLogs());
        if (r) notify("success", `Diagnostics written to ${r}`);
        return r ?? null;
      },
    }),
    [snapshot, settings, busyApp, toasts, events, lastBlock, now, notify, wrap],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
