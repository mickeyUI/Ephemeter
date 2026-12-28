import { useCallback, useEffect, useState } from "react";
import { api, errText } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import { useStore } from "@/lib/store";
import type { Settings as S } from "@/lib/types";
import { Btn, Card, Modal, PageHeader } from "@/components/ui";

/** Titled dark card section used to group related settings controls. */
function Section({ title, desc, children }: { title: string; desc?: string; children: React.ReactNode }) {
  return (
    <Card className="p-5">
      <h2 className="text-sm font-semibold text-zinc-100">{title}</h2>
      {desc && <p className="mt-0.5 text-xs text-zinc-400">{desc}</p>}
      <div className="mt-4 space-y-3">{children}</div>
    </Card>
  );
}

/** Settings page for service management, polling preferences, recovery, and logs. */
export function Settings() {
  const { settings, saveSettings, snapshot, installService, recover, exportLogs, notify } = useStore();
  const [draft, setDraft] = useState<S | null>(null);
  const [confirmRecover, setConfirmRecover] = useState(false);
  const [exported, setExported] = useState<string | null>(null);
  const [crashLog, setCrashLog] = useState<string | null>(null);
  const [loadingLog, setLoadingLog] = useState(false);
  const [copied, setCopied] = useState(false);
  useEffect(() => setDraft(settings), [settings]);

  const loadCrashLog = useCallback(async () => {
    setLoadingLog(true);
    try {
      const text = await api.getCrashLog(200);
      setCrashLog(text);
    } catch (e) {
      notify("error", errText(e));
    } finally {
      setLoadingLog(false);
    }
  }, [notify]);

  const handleCopyLog = async () => {
    try {
      const text = crashLog ?? (await api.getCrashLog(200));
      setCrashLog(text);
      await copyToClipboard(text);
      setCopied(true);
      notify("success", "Crash log copied to clipboard.");
      setTimeout(() => setCopied(false), 2000);
    } catch (e) {
      notify("error", errText(e));
    }
  };

  const dirty = !!draft && !!settings && JSON.stringify(draft) !== JSON.stringify(settings);
  const svc = snapshot?.service;

  return (
    <div className="max-w-3xl space-y-4">
      <PageHeader title="Settings" subtitle="Preferences, service management and recovery." />

      <Section title="Enforcement service" desc="WFP changes need administrator rights. Ephemeter keeps the UI unprivileged and delegates them to a small Windows service.">
        <div className="flex items-center justify-between gap-3">
          <div className="text-sm text-zinc-300">
            {svc?.state === "running" ? (
              <>
                <span className="font-medium text-emerald-400">Running</span>
                {svc.status && <span className="text-zinc-400"> · v{svc.status.version} · {svc.status.elevated ? "elevated (LocalSystem)" : "NOT elevated"}</span>}
              </>
            ) : (
              <span className="font-medium text-red-400">Not running</span>
            )}
            {svc?.message && <div className="mt-1 text-xs text-zinc-400">{svc.message}</div>}
          </div>
          <Btn variant="primary" onClick={installService}>
            Install / start service…
          </Btn>
        </div>
        <p className="text-xs text-zinc-500">
          Clicking opens a Windows UAC prompt once. The service is installed from the folder containing <code>ephemeter-svc.exe</code>; release installs must live under
          Program Files (the installer refuses user-writable folders).
        </p>
        {svc?.status && (
          <div className="rounded border border-zinc-800 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-400">
            DB: {svc.status.db_path}
            <br />
            Log: {svc.status.log_path}
          </div>
        )}
      </Section>

      <Section title="Monitoring">
        <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
          <span>
            Refresh interval
            <span className="block text-xs text-zinc-500">How often processes and connections are re-read.</span>
          </span>
          <select
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-100"
            value={draft?.refresh_secs ?? 3}
            onChange={(e) => draft && setDraft({ ...draft, refresh_secs: Number(e.target.value) })}
          >
            {[1, 2, 3, 5, 10, 30, 60].map((n) => (
              <option key={n} value={n}>
                {n} second{n === 1 ? "" : "s"}
              </option>
            ))}
          </select>
        </label>
        <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
          <span>
            Rollback window for new blocks
            <span className="block text-xs text-zinc-500">
              A new rule is removed automatically after this many seconds unless you press “Keep rule”. The service enforces this even if the UI is closed or crashes. 0 = off.
            </span>
          </span>
          <input
            type="number"
            min={0}
            max={600}
            className="w-24 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-100"
            value={draft?.confirm_secs ?? 0}
            onChange={(e) => draft && setDraft({ ...draft, confirm_secs: Math.max(0, Math.min(600, Number(e.target.value) || 0)) })}
          />
        </label>
        <label className="flex items-center justify-between gap-4 text-sm text-zinc-200">
          <span>
            Include running child processes by default
            <span className="block text-xs text-zinc-500">Pre-selects the option in the block dialog.</span>
          </span>
          <input type="checkbox" checked={draft?.include_children ?? false} onChange={(e) => draft && setDraft({ ...draft, include_children: e.target.checked })} />
        </label>
        <div className="flex justify-end">
          <Btn variant="primary" disabled={!dirty} onClick={() => draft && saveSettings(draft)}>
            Save
          </Btn>
        </div>
        <div className="flex items-center justify-between border-t border-zinc-800 pt-3 text-sm text-zinc-500">
          <span>
            Start Ephemeter with Windows
            <span className="block text-xs">Not yet implemented. (Block rules themselves are restored by the service at boot, no UI needed.)</span>
          </span>
          <input type="checkbox" disabled />
        </div>
      </Section>

      <Section title="Recovery" desc="If something is wrong with connectivity, this removes everything Ephemeter installed.">
        <div className="flex items-center justify-between gap-3">
          <div className="text-sm text-zinc-300">
            Restore firewall rules
            <span className="block text-xs text-zinc-500">
              Deletes every Ephemeter filter, the sublayer and the provider from Windows Filtering Platform, and clears all stored rules. Other firewall rules are never touched.
            </span>
          </div>
          <Btn variant="danger" onClick={() => setConfirmRecover(true)}>
            Remove all Ephemeter rules
          </Btn>
        </div>
        <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-400">
          <b>If the app or service will not start:</b> open an administrator Command Prompt and run
          <pre className="mt-1 rounded bg-black/60 p-2 text-zinc-200">"C:\Program Files\Ephemeter\ephemeter-svc.exe" recover</pre>
          This works without the UI and without the service running.
        </div>
      </Section>

      <Section
        title="Crash log & diagnostics"
        desc="Copy recent logs and errors to share for debugging. Windows usernames and home folder paths are automatically scrubbed before copying or exporting."
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-2">
            <Btn variant="primary" size="sm" onClick={handleCopyLog}>
              {copied ? "Copied!" : "Copy logs"}
            </Btn>
            <Btn size="sm" disabled={loadingLog} onClick={loadCrashLog}>
              {loadingLog ? "Loading…" : crashLog ? "Refresh preview" : "Preview log"}
            </Btn>
          </div>
          <Btn
            size="sm"
            onClick={async () => {
              setExported(await exportLogs());
            }}
          >
            Export to file…
          </Btn>
        </div>
        {crashLog && (
          <pre className="max-h-60 overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
            {crashLog}
          </pre>
        )}
        <p className="text-[11px] text-zinc-500">
          Direct feedback sending isn’t enabled yet — copy the log above and paste it when reporting an issue.
        </p>
        {exported && <div className="rounded border border-emerald-800/70 bg-emerald-950/60 p-2 font-mono text-xs break-all text-emerald-300">{exported}</div>}
      </Section>

      {confirmRecover && (
        <Modal
          title="Remove all Ephemeter rules?"
          onClose={() => setConfirmRecover(false)}
          footer={
            <>
              <Btn onClick={() => setConfirmRecover(false)}>Cancel</Btn>
              <Btn
                variant="danger"
                onClick={async () => {
                  setConfirmRecover(false);
                  await recover();
                }}
              >
                Remove all rules
              </Btn>
            </>
          }
        >
          <p>Every blocked application will be allowed to use the network again. This cannot be undone (you can re-block applications afterwards).</p>
        </Modal>
      )}
    </div>
  );
}
