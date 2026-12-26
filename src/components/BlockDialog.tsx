import { useState } from "react";
import type { Application } from "@/lib/types";
import { useStore } from "@/lib/store";
import { Btn, Modal } from "./ui";

export function BlockDialog({ app, onClose }: { app: Application; onClose: () => void }) {
  const { block, settings } = useStore();
  const [children, setChildren] = useState(settings?.include_children ?? false);
  const [busy, setBusy] = useState(false);
  const confirmSecs = settings?.confirm_secs ?? 0;

  return (
    <Modal
      title={`Block ${app.display_name}?`}
      onClose={onClose}
      footer={
        <>
          <Btn onClick={onClose} disabled={busy}>
            Cancel
          </Btn>
          <Btn
            variant="danger"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              await block(app, children);
              onClose();
            }}
          >
            {busy ? "Applying…" : "Block network access"}
          </Btn>
        </>
      }
    >
      <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs break-all text-zinc-300">{app.exe_path}</div>
      <ul className="list-disc space-y-1.5 pl-5">
        <li>
          A Windows Filtering Platform rule is created for this <b>executable</b> (all {app.process_count} running process
          {app.process_count === 1 ? "" : "es"} and any future launch). Inbound and outbound traffic is blocked, <b>including loopback</b> (localhost).
        </li>
        <li>Established IPv4 TCP connections are reset immediately. IPv6 connections are cut by Windows re-authorization.</li>
        <li>The rule is stored by Windows and survives restarts and reboots until you unblock the app.</li>
        {confirmSecs > 0 ? (
          <li className="text-amber-300">
            Safety net: unless you press <b>Keep rule</b> within {confirmSecs}s, the rule is rolled back automatically (change this in Settings).
          </li>
        ) : (
          <li className="text-amber-300">Auto-rollback is disabled in Settings: the rule is permanent immediately.</li>
        )}
      </ul>
      <label className="flex items-start gap-2 rounded-md border border-zinc-800 bg-zinc-950/60 p-3">
        <input type="checkbox" className="mt-0.5" checked={children} onChange={(e) => setChildren(e.target.checked)} />
        <span>
          Also block executables of child processes currently running under this app
          <span className="block text-xs text-zinc-400">
            Processes of the same .exe are always covered. Helpers with a different .exe are only covered if they are running right now; Windows system
            programs are never included.
          </span>
        </span>
      </label>
    </Modal>
  );
}
