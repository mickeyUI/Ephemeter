import { useEffect, useState } from "react";
import { useStore } from "@/lib/store";
import type { Settings as S } from "@/lib/types";
import { Btn, Card, Modal, PageHeader } from "@/components/ui";

function Section({ title, desc, children }: { title: string; desc?: string; children: React.ReactNode }) {
  return (
    <Card className="p-5">
      <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
      {desc && <p className="mt-0.5 text-xs text-slate-500">{desc}</p>}
      <div className="mt-4 space-y-3">{children}</div>
    </Card>
  );
}

export function Settings() {
  const { settings, saveSettings, snapshot, installService, recover, exportLogs } = useStore();
  const [draft, setDraft] = useState<S | null>(null);
  const [confirmRecover, setConfirmRecover] = useState(false);
  const [exported, setExported] = useState<string | null>(null);
  useEffect(() => setDraft(settings), [settings]);

  const dirty = !!draft && !!settings && JSON.stringify(draft) !== JSON.stringify(settings);
  const svc = snapshot?.service;

  return (
    <div className="max-w-3xl space-y-4">
      <PageHeader title="Settings" subtitle="Preferences, service management and recovery." />

      <Section title="Enforcement service" desc="WFP changes need administrator rights. NetControl keeps the UI unprivileged and delegates them to a small Windows service.">
        <div className="flex items-center justify-between gap-3">
          <div className="text-sm text-slate-700">
            {svc?.state === "running" ? (
              <>
                <span className="font-medium text-emerald-700">Running</span>
                {svc.status && <span className="text-slate-500"> · v{svc.status.version} · {svc.status.elevated ? "elevated (LocalSystem)" : "NOT elevated"}</span>}
              </>
            ) : (
              <span className="font-medium text-red-700">Not running</span>
            )}
            {svc?.message && <div className="mt-1 text-xs text-slate-500">{svc.message}</div>}
          </div>
          <Btn variant="primary" onClick={installService}>
            Install / start service…
          </Btn>
        </div>
        <p className="text-xs text-slate-500">
          Clicking opens a Windows UAC prompt once. The service is installed from the folder containing <code>netcontrol-svc.exe</code>; release installs must live under
          Program Files (the installer refuses user-writable folders).
        </p>
        {svc?.status && (
          <div className="rounded bg-slate-50 p-2 font-mono text-[11px] text-slate-600">
            DB: {svc.status.db_path}
            <br />
            Log: {svc.status.log_path}
          </div>
        )}
      </Section>

      <Section title="Monitoring">
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>
            Refresh interval
            <span className="block text-xs text-slate-500">How often processes and connections are re-read.</span>
          </span>
          <select
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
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
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>
            Rollback window for new blocks
            <span className="block text-xs text-slate-500">
              A new rule is removed automatically after this many seconds unless you press “Keep rule”. The service enforces this even if the UI is closed or crashes. 0 = off.
            </span>
          </span>
          <input
            type="number"
            min={0}
            max={600}
            className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
            value={draft?.confirm_secs ?? 0}
            onChange={(e) => draft && setDraft({ ...draft, confirm_secs: Math.max(0, Math.min(600, Number(e.target.value) || 0)) })}
          />
        </label>
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>
            Include running child processes by default
            <span className="block text-xs text-slate-500">Pre-selects the option in the block dialog.</span>
          </span>
          <input type="checkbox" checked={draft?.include_children ?? false} onChange={(e) => draft && setDraft({ ...draft, include_children: e.target.checked })} />
        </label>
        <div className="flex justify-end">
          <Btn variant="primary" disabled={!dirty} onClick={() => draft && saveSettings(draft)}>
            Save
          </Btn>
        </div>
        <div className="flex items-center justify-between border-t border-slate-100 pt-3 text-sm text-slate-400">
          <span>
            Start NetControl with Windows
            <span className="block text-xs">Optional for Milestone 1 - not implemented. (Block rules themselves are restored by the service at boot, no UI needed.)</span>
          </span>
          <input type="checkbox" disabled />
        </div>
      </Section>

      <Section title="Recovery" desc="If something is wrong with connectivity, this removes everything NetControl installed.">
        <div className="flex items-center justify-between gap-3">
          <div className="text-sm text-slate-700">
            Restore firewall rules
            <span className="block text-xs text-slate-500">
              Deletes every NetControl filter, the sublayer and the provider from Windows Filtering Platform, and clears all stored rules. Other firewall rules are never touched.
            </span>
          </div>
          <Btn variant="danger" onClick={() => setConfirmRecover(true)}>
            Remove all NetControl rules
          </Btn>
        </div>
        <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600">
          <b>If the app or service will not start:</b> open an administrator Command Prompt and run
          <pre className="mt-1 rounded bg-slate-900 p-2 text-slate-100">"C:\Program Files\NetControl\netcontrol-svc.exe" recover</pre>
          This works without the UI and without the service running.
        </div>
      </Section>

      <Section title="Diagnostics">
        <div className="flex items-center justify-between gap-3">
          <div className="text-sm text-slate-700">
            Export diagnostic logs
            <span className="block text-xs text-slate-500">Service log, UI log, rules and service state, saved as a text file in your Documents folder.</span>
          </div>
          <Btn
            onClick={async () => {
              setExported(await exportLogs());
            }}
          >
            Export…
          </Btn>
        </div>
        {exported && <div className="rounded bg-emerald-50 p-2 font-mono text-xs break-all text-emerald-800">{exported}</div>}
      </Section>

      {confirmRecover && (
        <Modal
          title="Remove all NetControl rules?"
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
