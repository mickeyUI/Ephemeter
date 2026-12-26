// @vitest-environment jsdom
// Frontend smoke test. The Tauri bridge is mocked HERE (test only) so the real
// React code paths - filtering, dialogs, command payloads - can be exercised
// without a Windows host. The shipped app contains no mock data.
import { describe, it, expect, beforeEach } from "vitest";
import { act } from "react";
import { createRoot } from "react-dom/client";
import type { Snapshot } from "../src/lib/types";

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const app = (over: any) => ({
  id: "x", name: "x.exe", display_name: "X", exe_path: "C:\\p\\x.exe", path_accessible: true, running: true, pids: [1], process_count: 1,
  processes: [{ pid: 1, ppid: 0, name: "x.exe", exe_path: "C:\\p\\x.exe", display_name: null, start_time: 133000000000000000 }],
  status: "allowed", rule: null, connection_count: 0, established_count: 0, listening_count: 0, uses_network: false, can_block: true, cannot_block_reason: null, ...over,
});

const now = Math.floor(Date.now() / 1000);
const snapshot: Snapshot = {
  timestamp_ms: Date.now(),
  applications: [
    app({ id: "c:\\p\\chat.exe", name: "chat.exe", display_name: "Chat Client", exe_path: "C:\\p\\chat.exe", pids: [10, 11], process_count: 2, uses_network: true, established_count: 1, connection_count: 1 }),
    app({
      id: "c:\\p\\old.exe", name: "old.exe", display_name: "Old Tool", exe_path: "C:\\p\\old.exe", pids: [], process_count: 0, processes: [], running: false, status: "blocked",
      rule: { path: "C:\\p\\old.exe", display_name: "Old Tool", created_at: now - 60, parent_path: null, pending_until: null, enforced: true, filter_count: 4 },
    }),
    app({ id: "name:system", name: "System", display_name: "System", exe_path: null, path_accessible: false, pids: [4], can_block: false, cannot_block_reason: "Executable path is not accessible" }),
  ],
  connections: [
    { pid: 10, process_start: 1, process_name: "chat.exe", app_id: "c:\\p\\chat.exe", app_name: "Chat Client", protocol: "TCP", ipv6: false, local_addr: "10.0.0.2", local_port: 50000, remote_addr: "93.184.216.34", remote_port: 443, state: "ESTABLISHED", kind: "established" },
    { pid: 10, process_start: 1, process_name: "chat.exe", app_id: "c:\\p\\chat.exe", app_name: "Chat Client", protocol: "TCP", ipv6: false, local_addr: "0.0.0.0", local_port: 8080, remote_addr: "", remote_port: 0, state: "LISTEN", kind: "listening" },
  ],
  stats: { running_apps: 2, blocked_apps: 1, established_connections: 1, listening_sockets: 1, total_sockets: 2, protection: "ok", protection_detail: "All 1 rule(s) are enforced by Windows Filtering Platform." },
  service: { state: "running", status: { version: "0.1.0", elevated: true, wfp_ready: true, engine_error: null, rule_count: 1, filter_count: 4, db_path: "db", log_path: "log" }, message: null, ui_elevated: false },
  errors: [],
  refresh_count: 1,
};

let calls: Array<{ cmd: string; args: any }> = [];
const callbacks = new Map<number, (e: any) => void>();
let cbId = 1;

beforeEach(() => {
  calls = [];
  (window as any).__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  (window as any).__TAURI_INTERNALS__ = {
    transformCallback: (cb: any) => {
      const id = cbId++;
      callbacks.set(id, cb);
      return id;
    },
    unregisterCallback: () => {},
    invoke: async (cmd: string, args: any) => {
      calls.push({ cmd, args });
      switch (cmd) {
        case "get_snapshot": return snapshot;
        case "get_settings": return { refresh_secs: 3, confirm_secs: 30, include_children: false };
        case "block_application": return { rules: [], terminated_connections: 2, failed_terminations: 0, remaining_established: 0, remaining_ipv6: 0, warnings: [] };
        default: return null;
      }
    },
  };
});

const tick = () => act(async () => { await new Promise((r) => setTimeout(r, 20)); });
const text = (el: Element | null) => el?.textContent ?? "";
const byText = (sel: string, t: string) => [...document.querySelectorAll(sel)].find((e) => text(e).includes(t)) as HTMLElement | undefined;

describe("Ephemeter UI", () => {
  it("renders, filters, and sends the right block command", async () => {
    const { default: App } = await import("../src/App");
    const host = document.createElement("div");
    document.body.appendChild(host);
    const root = createRoot(host);
    await act(async () => root.render(<App />));
    await tick();

    // Dashboard numbers come from the snapshot
    expect(text(host)).toContain("Data consumed today");
    expect(text(host)).toContain("2 running apps");
    expect(text(host)).toContain("Rules enforced");

    // Applications page
    await act(async () => byText("nav button", "Applications")!.click());
    expect(text(host)).toContain("Chat Client");
    expect(text(host)).toContain("Old Tool");
    expect(text(host)).toContain("path not accessible");

    // Blocked filter
    await act(async () => byText("button", "Blocked")!.click());
    const rowsBlocked = [...host.querySelectorAll("tbody tr")].map((r) => text(r));
    expect(rowsBlocked.some((r) => r.includes("Old Tool"))).toBe(true);
    expect(rowsBlocked.some((r) => r.includes("Chat Client"))).toBe(false);
    expect(text(host)).toContain("Unblock");

    // "Using the network" filter
    await act(async () => byText("button", "Using the network")!.click());
    expect([...host.querySelectorAll("tbody tr")].map((r) => text(r)).join()).toContain("Chat Client");
    expect(text(host)).not.toContain("Old Tool");

    // Protected process has a disabled Block button
    await act(async () => byText("button", "All")!.click());
    const sysRow = [...host.querySelectorAll("tbody tr")].find((r) => text(r).includes("path not accessible"))!;
    expect((sysRow.querySelector("button[class*='bg-red']") as HTMLButtonElement).disabled).toBe(true);

    // Block Chat Client via the dialog
    const chatRow = [...host.querySelectorAll("tbody tr")].find((r) => text(r).includes("Chat Client"))!;
    await act(async () => (chatRow.querySelector("button[class*='bg-red']") as HTMLButtonElement).click());
    expect(text(document.body)).toContain("Block Chat Client?");
    expect(text(document.body)).toContain("including loopback");
    await act(async () => byText("button", "Block network access")!.click());
    await tick();
    const blockCall = calls.find((c) => c.cmd === "block_application");
    expect(blockCall?.args).toEqual({ appId: "c:\\p\\chat.exe", includeChildren: false });
    expect(text(document.body)).toContain("2 existing TCP connection(s) reset");

    // Unblock sends the right command
    await act(async () => byText("button", "Blocked")!.click());
    await act(async () => byText("button", "Unblock")!.click());
    await tick();
    expect(calls.find((c) => c.cmd === "unblock_application")?.args).toEqual({ appId: "c:\\p\\old.exe" });

    // Network activity page separates established from listening
    await act(async () => byText("nav button", "Network activity")!.click());
    expect(text(host)).toContain("93.184.216.34");
    expect(text(host)).not.toContain("LISTENING");
    await act(async () => byText("button", "Listening / UDP")!.click());
    expect(text(host)).toContain("LISTENING");

    root.unmount();
  });

  it("shows no data and no fake status outside the desktop shell", async () => {
    delete (window as any).__TAURI_INTERNALS__;
    const { default: App } = await import("../src/App");
    const host = document.createElement("div");
    document.body.appendChild(host);
    const root = createRoot(host);
    await act(async () => root.render(<App />));
    expect(text(host)).toContain("desktop shell not detected");
    expect(text(host)).not.toContain("Chat Client");
    root.unmount();
  });
});
