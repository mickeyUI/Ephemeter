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
