# NetControl — Milestone 1: application discovery and network blocking

Windows 10/11 desktop app (Tauri 2 + React/TypeScript + Tailwind, Rust backend) that lists running
applications, shows their network connections, and **blocks / unblocks an application's network access
with Windows Filtering Platform (WFP)**.

> **Honesty note on testing.** This code was written and verified in a Linux sandbox with no Windows,
> no WFP and no GUI. What *was* verified, and what *was not*, is listed precisely in
> [Tests performed](#tests-performed-and-results). The Windows acceptance tests (§10 of the brief) must be
> run on a Windows machine using the checklist below — they have **not** been run yet.

---

## 1. Layout

```
src/                         React + TS + Tailwind UI (Dashboard, Applications, Network activity, Settings)
src-tauri/
  Cargo.toml                 workspace: netcontrol (UI) · netcontrol-core · netcontrol-service
  src/                       Tauri app (UNPRIVILEGED)
    main.rs
    commands/{applications,connections,firewall}.rs     Tauri commands exposed to the frontend
    services/{application_service,connection_service,firewall_service}.rs
                                                         poller + events, IPC client for the service
  core/src/                  shared library (no Tauri dependency → testable on its own)
    windows/{processes,networking,wfp,elevation}.rs      native Windows APIs
    services/enforcement_service.rs                      rule orchestration (runs in the service)
    database/mod.rs                                      SQLite rule store
    models/{application,connection}.rs   policy.rs  grouping.rs  ipc.rs  logging.rs
  service/src/main.rs        netcontrol-svc.exe: Windows service host + admin CLI (install/recover/…)
```

The suggested structure put `windows/`, `database/` and `models/` in one crate. They are in a shared
`netcontrol-core` crate instead because **both** the unprivileged UI and the elevated service need them,
and keeping Tauri out of that crate lets it be type-checked and unit-tested without a GUI toolchain.

## 2. Architecture and privilege model

```
 ┌──────────── netcontrol.exe (Tauri UI, standard user) ───────────┐
 │ React UI ⇄ Tauri commands/events ⇄ poller (processes, sockets)  │
 └───────────────────────────────┬─────────────────────────────────┘
                                 │ JSON over \\.\pipe\NetControlSvc
                                 │ (local only, ACL: SYSTEM, Admins, Interactive users)
 ┌───────────────────────────────▼─────────────────────────────────┐
 │ netcontrol-svc.exe  (Windows service, LocalSystem, auto-start,   │
 │ depends on BFE).  Validates every request (policy.rs), owns     │
 │ SQLite rules (%ProgramData%\NetControl\netcontrol.db), talks    │
 │ to WFP, resets live connections, rolls back unconfirmed rules.  │
 └───────────────────────────────┬─────────────────────────────────┘
                                 ▼
              Base Filtering Engine — persistent provider/sublayer/filters
```

* The UI **never runs elevated**. Admin rights are needed once, to install the service (UAC prompt).
* Firewall policy lives in the BFE and the service, **not** in the UI: closing or crashing the UI changes nothing.
* In a plain browser (`npm run dev`) the UI shows a "desktop shell not detected" page and **no data** —
  nothing is simulated.

## 3. Build and run

Prerequisites (Windows 10/11 x64): Node 20+, Rust stable (`x86_64-pc-windows-msvc` toolchain),
Visual Studio Build Tools (**Desktop development with C++** workload and Windows 10/11 SDK — needed for
`link.exe` and the bundled SQLite), and WebView2 runtime (preinstalled on Windows 11).

```powershell
npm install
npm run tauri dev                          # builds netcontrol-svc.exe (debug), stages it, starts NetControl
```

To build the installable Windows prototype (NSIS):

```powershell
npm run tauri build                        # builds netcontrol-svc.exe (release), frontend, app, and installer
```

What `npm run tauri dev` and `npm run tauri build` do (via `scripts/tauri.mjs`):
* Build `netcontrol-service` (`netcontrol-svc.exe`) for the matching profile (`debug` for `dev`, `release` for `build`, or the `--target` triple if supplied) and abort immediately on failure.
* Stage `netcontrol-svc.exe` into `src-tauri/resources/netcontrol-svc.exe` (gitignored) so Tauri bundles it right next to `netcontrol.exe`.
* Launch `@tauri-apps/cli` with your forwarded arguments (`beforeBuildCommand` also calls `node scripts/tauri.mjs --prepare-only` if `npx tauri build` is run directly).

Installer output:
* `src-tauri\target\release\bundle\nsis\NetControl_0.1.0_x64-setup.exe`
* Configured with `bundle.windows.nsis.installMode = "perMachine"` so it installs both `netcontrol.exe` and
  `netcontrol-svc.exe` into `C:\Program Files\NetControl\`. That satisfies the service installer's
  safe-path check without weakening security or passing `--allow-unsafe-path`.
* The installer does **not** install or start the Windows service implicitly.

### First-run service setup

1. Run the installer (it prompts for administrator rights to install into `C:\Program Files\NetControl\`).
2. Launch **NetControl** from the Start Menu or `C:\Program Files\NetControl\netcontrol.exe` (runs unprivileged).
3. Open **Settings → Install / start service…** (or click the red banner button) and approve the UAC prompt.
4. Wait for the sidebar status to turn green (**Service running**).

## 4. Permissions (granting administrator rights)

Blocking needs the service. Either:

* **From the UI:** *Settings → Install / start service…* (or the red banner button). Windows shows a UAC
  prompt; approve it. An elevated console runs `netcontrol-svc install` and waits for a key press so you can read the result.
* **From an elevated prompt:**
  ```powershell
  "C:\Program Files\NetControl\netcontrol-svc.exe" install
  ```
  In development (`target\debug`) the installer *refuses* by default because the service runs as SYSTEM and a
  user-writable executable would be a privilege-escalation hole. The UI's debug builds pass
  `--allow-unsafe-path` for you; from the CLI add it yourself, for development only.

Other CLI commands: `uninstall [--keep-rules]`, `recover`, `status`, `run` (foreground, for debugging).

## 5. WFP implementation

Implemented in `core/src/windows/wfp.rs`.

| Object | Details |
|---|---|
| Provider | `NetControl`, fixed GUID, **persistent** – everything we create is tagged with it, so everything can be found and removed |
| Sublayer | `NetControl block rules`, persistent, weight 0x8000 |
| Filters | 4 per blocked executable, persistent, action **BLOCK**, at `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6` |
| Condition | `FWPM_CONDITION_ALE_APP_ID == FwpmGetAppIdFromFileName0(<exe path>)` – the program **image**, not name/PID |

* *Executable identity*: the app-id condition matches every process started from that image, current and future,
  including child processes that run the same executable. Optionally ("include child processes") the executables of
  descendants running at block time are added as additional rules (checked with creation times, so a reused PPID is not
  mistaken for a child; Windows-directory programs are never included). Children that spawn **later** with a *different*
  exe are not covered — WFP has no process-tree condition.
* *Existing connections*: ALE filters decide on new flows and Windows re-authorizes some existing ones, but that is not
  guaranteed for established TCP. So after the filters commit, the service resets every live **IPv4 TCP** connection of
  the blocked images with `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` and re-reads the table to report what remains.
  **IPv6 TCP has no equivalent Windows API**; those rely on WFP re-authorization and are reported to the user as "remaining".
  UDP has no connection state; later datagrams are blocked by the filters.
* *Atomicity*: every change is a WFP transaction – an error aborts it and nothing is committed.
* *Persistence*: filters are persistent (BFE stores them and applies them at boot, even before the service starts) and
  the intent is stored in SQLite. At service start `reconcile()` makes WFP match the DB: missing filters are re-created
  one rule at a time, **orphan filters without a DB rule are removed** (fail open).
* *Scope*: filters only name user-chosen executables. There is no catch-all filter. Loopback of a blocked app is also
  blocked (so local-server tests work) — this can break an app's internal localhost IPC; that is intended for "block".
* *Not blockable* (`policy.rs`, enforced inside the service): anything under the Windows directory (svchost, lsass, DNS
  client, BITS, Windows Update, the firewall service…), Windows Defender/Security components, NetControl's own
  executables, non-`.exe` or relative/`..` paths, processes whose path Windows hides.

## 6. Recovery mechanism

1. **Atomic transactions** – a failed rule application is rolled back by WFP; if the DB write fails after WFP commit, the filters are removed again.
2. **Never block-everything** – only named, policy-checked executables; essential Windows components and NetControl itself are refused.
3. **Probation / auto-rollback** (default 30 s, Settings): a new block stays "pending" until the user presses *Keep rule*.
   The deadline is stored in the DB and enforced by the **service** (survives UI crash/close and service restart); if it expires the rule is removed.
4. **Unblock removes WFP filters first**, then the DB row, so access returns even if the DB write fails.
5. **Settings → Remove all NetControl rules** (service call) deletes every filter of the provider, the sublayer, the provider and all DB rules.
6. **Offline recovery**: `netcontrol-svc.exe recover` from an elevated prompt – works without UI and without the service running; falls back to
   WFP-only removal if the DB is unreadable. The UI falls back to launching it (UAC) when the service is down. `uninstall` runs it first unless `--keep-rules`.
7. **Service auto-restart** on failure (3 restarts). If it is stopped, persistent filters stay (blocked apps stay blocked – intended) and are manageable via (6).
8. **Logging**: `%ProgramData%\NetControl\logs\service.log` (every block/unblock/rollback/recovery/error), `%LOCALAPPDATA%\NetControl\logs\ui.log`;
   *Settings → Export diagnostic logs* bundles both plus state into `Documents\NetControl-diagnostics-*.txt`.

Last-resort manual removal (no NetControl binaries): `netsh wfp show filters` lists filters (provider "NetControl") but `netsh` cannot delete them; reinstalling
NetControl and running `recover` is the supported path. Windows' own "Reset Windows Firewall" does **not** remove third-party WFP providers.

## 7. Process and connection discovery

* Processes: ToolHelp snapshot → `OpenProcess(QUERY_LIMITED_INFORMATION)` → `QueryFullProcessImageNameW` + `GetProcessTimes`. Identity = **(PID, creation time)**.
  Grouped by normalized executable path; display name from the file's version resource. Protected processes (path inaccessible) are listed but can't be blocked (no identity for WFP).
  Start/exit events are computed by diffing identities each refresh and pushed as `process-events`.
* Connections: `GetExtendedTcpTable/GetExtendedUdpTable` (v4+v6, owner PID). Established / listening / UDP endpoints are separate in the UI.
  Rows whose PID's start time doesn't match are not attributed (PID-reuse guard). **No byte counts** are shown — these tables don't have them.
* Limitations: 1-N second polling can miss short-lived connections; UDP shows bound endpoints only; other users' processes may be path-inaccessible unless elevated.

## 8. Tests performed and results

**Executed in the Linux build sandbox (all passed):**

| Test | Result |
|---|---|
| `cargo test -p netcontrol-core` – **13 unit tests**: rule DB CRUD / tree delete / probation / persistence across reopen; policy (Windows-dir, lookalike dirs, `..`, own binaries, Defender); grouping by path, listening vs established counts, **PID-reuse attribution guard**, stopped-but-blocked apps stay listed, "unknown" status when the service is down; IPC wire format; timestamp formatting | ✅ pass |
| `cargo check --target x86_64-pc-windows-gnu` of `netcontrol-core` and `netcontrol-service` against the real `windows` 0.61 bindings (WFP, IP Helper, ToolHelp, named pipes, SCM) – zero warnings; a planted type error was confirmed to be caught, i.e. the Windows modules really are compiled | ✅ compiles |
| `src-tauri/src/{commands,services}` (UI-side Rust) type-checked for the Windows target against a **stub** of the few Tauri types they use (`State`, `Manager::state`, `Emitter::emit`, `spawn_blocking`) | ✅ compiles against the stub |
| `npx vitest run tests` – 2 jsdom tests of the real React UI with a mocked Tauri bridge (test-only): rendering, search/filters, disabled Block for protected processes, block dialog → `block_application` payload, unblock payload, established vs listening separation, **no data shown outside the desktop shell** | ✅ pass |
| `tsc --noEmit` and `npm run build` | ✅ pass |

* **Latest Windows packaging check (this machine, without VS Build Tools / `link.exe`):**
  * `npx tsc --noEmit` — pass
  * `npx vitest run tests` — pass (2/2 tests)
  * `npm run build` — pass (`dist/index.html`)
  * `node --check scripts/tauri.mjs` and `npm run tauri -- --version` — pass (`tauri-cli 2.13.1`)
  * `src-tauri/tauri.conf.json` checked against `node_modules/@tauri-apps/cli/config.schema.json` — valid (`targets: ["nsis"]`, `installMode: "perMachine"`, `resources` map)
  * `npm run tauri dev` — invokes `scripts/tauri.mjs dev`, attempts `cargo build -p netcontrol-service`, and fails fast with exit code 1 because `link.exe` is missing (no silent fallback)
  * **Not verified here:** `cargo test -p netcontrol-core` on this machine, `netcontrol-svc.exe` compilation, `npm run tauri dev` launching the window, `npm run tauri build` producing the NSIS `.exe`, installing into `C:\Program Files\NetControl\`, the UAC service-install flow, and real WFP blocking.

**NOT executed:**
* Anything that needs Windows: real WFP filter creation, blocking a real program, connection reset, unblock, UI/service restart persistence,
  **reboot persistence**, the recovery CLI, UAC flows, the named-pipe ACL, the Tauri window itself.
* `cargo check` of the full Tauri crate (`src-tauri/src/main.rs` with the real Tauri runtime): the sandbox has 2 GB RAM and the machine
  thrashed compiling Tauri's `windows` dependency, so that single step was replaced by the stub check above. `main.rs` is ~35 lines of builder wiring.

Because none of the runtime acceptance criteria could be exercised here, **Milestone 1 is not signed off** until the checklist below passes on Windows.

### Windows acceptance checklist (run these)

Use the safe harness `scripts/Test-NetControl.ps1`: it copies `powershell.exe` to `C:\Temp\nc\ncclient.exe` (you block only that copy) and runs a
loopback echo server (`-Role server`, normal PowerShell) plus a client that keeps one connection open and pings once per second (`-Role client`, runs as `ncclient.exe`;
prints `CONNECTED`/`OK`/`FAIL`). Never test on svchost/lsass or programs you depend on.

1. Start NetControl, install service (UAC) → sidebar "Service running". **List** shows `ncclient.exe` with correct path/PID(s).
2. Network activity shows the client's ESTABLISHED socket to 127.0.0.1:8080; server's LISTENING socket.
3. Block `ncclient.exe` (client) → client prints errors/stalls **immediately** (existing connection reset); banner reports resets; status "Blocked", applied-at time shown.
4. Wait out probation without pressing *Keep* → rule disappears automatically (rollback). Block again and press *Keep rule*.
5. Unblock → client works again. Re-block, close the UI → client stays blocked; reopen → still "Blocked".
6. `sc stop NetControlSvc` → blocked app **stays blocked**; UI shows red "service not running". `sc start NetControlSvc` → state restored.
7. Reboot → before logging in to NetControl, client launched from the test folder is still blocked; service log shows `reconcile`.
8. `netcontrol-svc recover` (elevated) → all filters gone; `status` shows 0; client works.
9. Try blocking `C:\Windows\System32\...` or NetControl itself → refused with a clear message.
10. Kill the service mid-operation / run with BFE stopped → block fails with "No changes were made"; connectivity unchanged.

## 9. Known limitations and unfinished work

* **Untested on Windows** (see above). Expect to fix small runtime issues on first real run; the compile-level API usage is checked.
* IPv6 established TCP connections cannot be reset by an API; they rely on WFP re-authorization (reported honestly in the UI).
* Blocking includes loopback; no per-rule "allow localhost" option yet.
* WFP app-id filters cannot follow a process tree: later-spawned children with different executables are not blocked.
* Pipe ACL lets any *interactive local user* ask the service to block (policy-checked) / unblock; there is no per-user authorization. Acceptable for a single-user PC, not for multi-user machines.
* Rules are keyed by path: renaming/moving the exe, or an update that replaces the file, is a different identity (filters keep the old path; they are not auto-migrated). App ids are resolved when filters are added, so replacing the file in place keeps matching by path.
* Packaging: NSIS per-machine installer is configured in `src-tauri/tauri.conf.json` (not yet built/tested on a machine with MSVC Build Tools). The "start with Windows" option is intentionally not implemented (rules themselves are restored by the service at boot).
* Polling-based: very short connections can be missed; no ETW-based start/stop notifications.
* The probation timer uses the system clock; changing the clock backwards extends it.
* Standard-user UI cannot read path/start time of protected or other-session processes; they're listed as "path not accessible" and not blockable.
