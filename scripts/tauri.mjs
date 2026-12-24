import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const cargoManifest = path.join(repoRoot, "src-tauri", "Cargo.toml");
const stagedServiceDir = path.join(repoRoot, "src-tauri", "resources");
const stagedServicePath = path.join(stagedServiceDir, "netcontrol-svc.exe");
const tauriCliPath = path.join(repoRoot, "node_modules", "@tauri-apps", "cli", "tauri.js");

/**
 * Extract an optional Cargo/Tauri `--target` triple from CLI arguments.
 * Supports `--target <triple>`, `-t <triple>`, and `--target=<triple>`.
 */
function parseTargetTriple(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if ((arg === "--target" || arg === "-t") && i + 1 < args.length) {
      return args[i + 1];
    }
    if (arg.startsWith("--target=")) {
      return arg.slice("--target=".length);
    }
  }
  return null;
}

/**
 * Determine whether the Tauri invocation expects a release or debug service binary.
 * `dev` defaults to debug unless `--release` is passed; `build` defaults to release
 * unless `--debug` is passed.
 */
function isReleaseBuild(subcommand, args) {
  if (subcommand === "dev") {
    return args.includes("--release");
  }
  return !args.includes("--debug");
}

/**
 * Build `netcontrol-svc.exe` for Windows via Cargo and copy it to the staged
 * Tauri resource path so both `tauri dev` and installer bundling have the binary.
 * Exits immediately with a non-zero status on any failure instead of falling back.
 */
function prepareService({ release, target }) {
  const cargoArgs = ["build", "--manifest-path", cargoManifest, "-p", "netcontrol-service"];
  if (release) {
    cargoArgs.push("--release");
  }
  if (target) {
    cargoArgs.push("--target", target);
  }

  const profileDir = release ? "release" : "debug";
  const label = `netcontrol-service (${profileDir}${target ? `, ${target}` : ""})`;
  console.log(`[netcontrol] Building ${label}...`);

  const result = spawnSync("cargo", cargoArgs, {
    cwd: repoRoot,
    stdio: "inherit",
  });
  if (result.error) {
    console.error(`[netcontrol] Failed to run cargo: ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }

  const builtBinary = target
    ? path.join(repoRoot, "src-tauri", "target", target, profileDir, "netcontrol-svc.exe")
    : path.join(repoRoot, "src-tauri", "target", profileDir, "netcontrol-svc.exe");

  if (!existsSync(builtBinary)) {
    console.error(`[netcontrol] Expected service executable was not produced at: ${builtBinary}`);
    process.exit(1);
  }

  mkdirSync(stagedServiceDir, { recursive: true });
  copyFileSync(builtBinary, stagedServicePath);
  console.log(`[netcontrol] Staged ${builtBinary} -> ${stagedServicePath}`);
}

/**
 * Run the local `@tauri-apps/cli` entrypoint with the given arguments and
 * propagate its exit code.
 */
function runTauri(args, env = process.env) {
  if (!existsSync(tauriCliPath)) {
    console.error(`[netcontrol] Tauri CLI not found at ${tauriCliPath}. Run \`npm install\` first.`);
    process.exit(1);
  }

  const result = spawnSync(process.execPath, [tauriCliPath, ...args], {
    cwd: repoRoot,
    stdio: "inherit",
    env,
  });
  if (result.error) {
    console.error(`[netcontrol] Failed to launch Tauri CLI: ${result.error.message}`);
    process.exit(1);
  }
  process.exit(result.status ?? 1);
}

/**
 * Entry point for `npm run tauri <subcommand>`.
 * Builds and stages `netcontrol-svc.exe` before `dev` and `build`, and supports
 * `--prepare-only` when invoked from Tauri's `beforeBuildCommand`.
 */
function main() {
  const args = process.argv.slice(2);
  const subcommand = args[0];

  if (subcommand === "--prepare-only") {
    if (process.env.NETCONTROL_SERVICE_PREPARED === "1") {
      return;
    }
    const rest = args.slice(1);
    prepareService({
      release: !rest.includes("--debug"),
      target: parseTargetTriple(rest),
    });
    return;
  }

  if (subcommand === "dev" || subcommand === "build") {
    const rest = args.slice(1);
    prepareService({
      release: isReleaseBuild(subcommand, rest),
      target: parseTargetTriple(rest),
    });
    runTauri(args, { ...process.env, NETCONTROL_SERVICE_PREPARED: "1" });
    return;
  }

  runTauri(args);
}

main();
