/** FILETIME ticks (100ns since 1601-01-01) -> Date. */
export function fileTimeToDate(t: number): Date | null {
  if (!t) return null;
  const ms = t / 10_000 - 11_644_473_600_000;
  return new Date(ms);
}

export function fmtUnix(secs: number | null | undefined): string {
  if (!secs) return "—";
  return new Date(secs * 1000).toLocaleString();
}

export function fmtDate(d: Date | null): string {
  return d ? d.toLocaleString() : "unknown";
}

export function fileName(path: string | null): string {
  if (!path) return "";
  return path.split(/[\\/]/).pop() ?? path;
}

export function dirName(path: string | null): string {
  if (!path) return "";
  const i = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return i > 0 ? path.slice(0, i) : "";
}

/** Format a byte count into a compact human-readable string (e.g. `12.4 MB`). */
export function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(value >= 100 ? 0 : 1)} ${units[idx]}`;
}
