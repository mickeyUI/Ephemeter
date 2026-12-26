# Ephemeter — Windows Network & Data Management

![Rust](https://img.shields.io/badge/Rust-Tauri_2-000000?logo=rust&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript-61DAFB?logo=react&logoColor=black)
![Platform](https://img.shields.io/badge/Platform-Windows_10%2F11-0078D6?logo=windows&logoColor=white)
![WFP](https://img.shields.io/badge/Firewall-Windows_Filtering_Platform-4B5563)

Windows 10/11 desktop app (Tauri 2 + React/TypeScript + Tailwind dark-first UI, Rust backend, SQLite) that lets you control which applications can access the internet, pause all traffic with a kill switch, block domains, track per-application data usage via Windows ETW, set budgets/allocations with rolling-average predictions, and configure operating modes.

## Contents

1. [Features Implemented](#features-implemented)
2. [Architecture](#architecture)
3. [Build & Run](#build--run)
4. [Safety & Recovery](#safety--recovery)
5. [Safe Blocking Test Harness](#safe-blocking-test-harness)
6. [Verification Status](#verification-status)
7. [Honest Limitations](#honest-limitations)

## Features Implemented

- **Per-application blocking (WFP):** Persistent Windows Filtering Platform filters (`ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`) keyed by executable image (`ALE_APP_ID`), atomic transactions, IPv4 TCP connection reset (`SetTcpEntry`), probation auto-rollback, startup `reconcile()`, and emergency `ephemeter-svc.exe recover`.
- **Global kill switch (WFP):** High-weight permits for Ephemeter itself plus low-weight catch-all block filters across all 4 ALE layers, togglable from **Dashboard** or **Policies**, and cleared by `recover`.
- **Real-time traffic monitoring (ETW, no custom kernel driver):** Dedicated `EphemeterNetTrace` real-time session on `Microsoft-Windows-Kernel-Network`, counting only TCP/UDP send & receive opcodes (`10/11`, `26/27`, `42/43`, `58/59`) to avoid double-counting retransmits, flushed every 10 seconds to SQLite `traffic_usage` in 60-second buckets.
- **Data budgets, allocations & predictions:** Global daily/weekly/monthly budgets, per-application allocations (warn or auto-block non-system apps), deduplicated `usage_alerts`, **Auto** mode hourly spike alerts, and rolling-average estimates for remaining days and exhaustion dates.
- **Operating modes & domain rules:** Central `policies::evaluate()` engine covering `Ultimate Lockdown`, `Controlled`, `Auto`, and `Custom`. Global domain blocks resolve via DNS to IPv4/IPv6 WFP block filters (refreshed on startup, rule changes, and every 5 minutes, with optional temporary expiration).
- **Active-window (foreground-only) tracking:** Live `GetForegroundWindow` detection inside the interactive UI session, with configurable grace period, exempt apps list, and safe monitoring-only default.
- **Versioned SQLite schema:** Transactional, idempotent migrations (`v1` legacy `rules` preserved, `v2` adds `applications`, `application_permissions`, `domain_rules`, `connections_log`, `traffic_usage`, `data_budgets`, `application_allocations`, `policy_configs`, and `usage_alerts`).
- **Dark-first 6-page UI:** **Dashboard**, **Applications**, **Network activity**, **Data management**, **Policies**, and **Settings**. In a plain browser (`npm run dev`), the UI shows a "desktop shell not detected" screen with no fake data.

## Architecture

```text
ephemeter.exe (unprivileged Tauri UI)
  ├─ React + TypeScript + Tailwind dark-first UI
  ├─ Process/socket polling (ToolHelp + IP Helper) & live foreground window detection
  └─ Named pipe IPC (\\.\pipe\EphemeterSvc, ACL: SYSTEM, Admins, Interactive users)
           │
           ▼
ephemeter-svc.exe (Windows service, LocalSystem, auto-start, depends on BFE)
  ├─ WFP enforcement (per-app blocks, kill switch, DNS-resolved domain IP blocks)
  ├─ ETW network traffic collector (Microsoft-Windows-Kernel-Network)
  ├─ Budget, allocation, Auto spike alert, and probation rollback loops
  └─ SQLite database (%ProgramData%\Ephemeter\ephemeter.db)
```

### Project Layout

```text
src/                         React + TS + Tailwind UI (6 pages)
scripts/
  tauri.mjs                  Builds & stages ephemeter-svc.exe before dev/build
  Test-Ephemeter.ps1         Safe loopback test harness (copies powershell.exe -> ecclient.exe)
tests/
  ui.smoke.test.tsx          jsdom smoke tests with mocked Tauri bridge
src-tauri/
  src/commands/              Tauri commands (applications, connections, firewall, traffic, budget, policy)
  core/src/
    models/                  application, connection, traffic, budget, policy_config
    windows/                 processes, networking, wfp, elevation, traffic (ETW), foreground
    database/mod.rs          SQLite store + versioned migrations
    budgets.rs               Period alignment & rolling-average prediction math
    policies.rs              Central operating-mode policy evaluator
    policy.rs                Safety guardrails (Windows dir, Defender, Ephemeter self-protection)
    grouping.rs              Process grouping & PID-reuse attribution guard
    ipc.rs                   Named-pipe JSON protocol
    services/enforcement_service.rs
  service/src/main.rs        Windows service host + CLI (install/uninstall/recover/status/run)
```

## Build & Run

Prerequisites (Windows 10/11 x64): Node 20+, Rust stable (`x86_64-pc-windows-msvc`), Visual Studio Build Tools (**Desktop development with C++** + Windows 10/11 SDK), and WebView2 runtime.

```powershell
npm install
npm run tauri dev            # builds & stages ephemeter-svc.exe (debug), launches Ephemeter
```

To build the NSIS installer (`perMachine`, installs into `C:\Program Files\Ephemeter\`):

```powershell
npm run tauri build
```

Output: `src-tauri\target\release\bundle\nsis\Ephemeter_0.1.0_x64-setup.exe`.

### First-run Service Setup

1. Launch **Ephemeter** (runs unprivileged).
2. Open **Settings → Install / start service…** (or click **Enable protection** in the top banner) and approve the UAC prompt.
3. Wait for the sidebar indicator to turn green (**Protection active**).
4. Note: `ephemeter-svc.exe install` automatically stops and restarts an already-running service so newly built binaries take effect. In development, if Cargo reports the `.exe` is locked, run `sc.exe stop EphemeterSvc` in an elevated prompt before `npm run tauri dev`.

## Safety & Recovery

- **Safety guardrails (`policy.rs`):** Essential Windows directories, Defender/Security binaries, and Ephemeter's own executables cannot be blocked.
- **Probation auto-rollback:** New blocks automatically roll back after the configured window (default 30s) unless confirmed via **Keep rule** — enforced by the service even if the UI closes.
- **In-app recovery:** **Settings → Remove all Ephemeter rules** deletes every Ephemeter filter (app blocks, kill switch, domain IP filters), sublayer, provider, and stored rule.
- **Offline recovery (Admin prompt):**
  ```powershell
  "C:\Program Files\Ephemeter\ephemeter-svc.exe" recover
  ```
- **Logs:** `%ProgramData%\Ephemeter\logs\service.log` and `%LOCALAPPDATA%\Ephemeter\logs\ui.log` (exportable via **Settings → Export diagnostic logs**).

## Safe Blocking Test Harness

Use `scripts/Test-Ephemeter.ps1` (three normal PowerShell windows, no admin needed):

```powershell
.\scripts\Test-Ephemeter.ps1 -Role setup     # creates C:\Temp\ephemeter-test\ecclient.exe
.\scripts\Test-Ephemeter.ps1 -Role server    # window 1: loopback echo server on 127.0.0.1:18080
.\scripts\Test-Ephemeter.ps1 -Role client    # window 2: runs as ecclient.exe, pings every second
```

- Block `ecclient.exe` in **Applications** → client prints `FAIL` immediately and cannot reconnect.
- Unblock (or let probation expire) → client prints `CONNECTED` / `OK` again.

## Verification Status

Verified on this Windows machine:
- `npx tsc --noEmit` — pass
- `npx vitest run tests` — pass (2/2 tests)
- `npm run build` — pass (`dist/index.html`)
- `cargo test --manifest-path src-tauri/Cargo.toml -p ephemeter-core` — pass (24/24 unit tests: migrations, rule DB, traffic accumulation, budgets/predictions, policy engine, domain matching, foreground policy, grouping/PID reuse, IPC, timestamps)
- `cargo check --manifest-path src-tauri/Cargo.toml -p ephemeter-service` — pass (0 warnings)
- Live runtime: `EphemeterSvc` installed and running with `wfp_ready: true` and `ETW (Microsoft-Windows-Kernel-Network)` active; global budget & predictions verified in the UI.

Not yet verified end-to-end:
- Full 10-step reboot/crash acceptance checklist on Windows.
- Release NSIS installer build & installation into `C:\Program Files\Ephemeter\`.

## Honest Limitations

- **No custom kernel driver:** Per-app bandwidth throttling falls back to notify-only.
- **Domain filtering:** Global domain blocks use DNS-resolved IP filters in WFP. Encrypted DNS (DoH), shared CDNs, ECH, and QUIC prevent 100% visibility/blocking without a local proxy or TLS interception. Per-app domain rules are stored and evaluated by `policies::evaluate()`.
- **Active-window (foreground-only) mode:** Live window focus detection works in the UI session, with safe monitoring-only default; dynamic per-focus WFP rewriting is not enabled yet.
- **IPv6 TCP resets:** Windows has no API equivalent to `SetTcpEntry` for IPv6; established IPv6 TCP connections rely on WFP re-authorization.
- **Loopback included:** Blocking an app also blocks its localhost traffic.
- **Single-user pipe ACL:** Any interactive local user can send policy-checked requests to the service.
