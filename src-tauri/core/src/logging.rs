//! Tiny dependency-free file logger used by both the UI process and the
//! elevated service. Every firewall operation and error is recorded.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

struct Sink {
    component: &'static str,
    path: PathBuf,
}

static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();
const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// `%ProgramData%\Ephemeter` - owned by the service (DB + service log).
pub fn program_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("Ephemeter")
}

/// `%LOCALAPPDATA%\Ephemeter` - per-user UI data (log + settings).
pub fn local_app_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("Ephemeter")
}

/// Initialize the global file logger sink for the given component.
pub fn init(component: &'static str, dir: &Path, file_name: &str) -> PathBuf {
    let _ = fs::create_dir_all(dir);
    let path = dir.join(file_name);
    let _ = SINK.set(Mutex::new(Sink { component, path: path.clone() }));
    path
}

/// Install a process-wide panic hook that writes `[PANIC]` entries (message and
/// source location) to the initialized log file before calling the default hook.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".into());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".into()
        };
        log("PANIC", &format!("at {loc}: {msg}"));
        default(info);
    }));
}

/// Replace user home directory prefixes and `C:\Users\<name>` segments with
/// `<USER_DIR>` so logs can be shared without leaking local usernames.
pub fn scrub_user_paths(input: &str) -> String {
    let mut out = input.to_string();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() {
            out = replace_case_insensitive(&out, trimmed, "<USER_DIR>");
            let escaped = trimmed.replace('\\', "\\\\");
            out = replace_case_insensitive(&out, &escaped, "<USER_DIR>");
            let slashed = trimmed.replace('\\', "/");
            out = replace_case_insensitive(&out, &slashed, "<USER_DIR>");
        }
    }
    scrub_users_segments(&out)
}

/// Replace all case-insensitive occurrences of `needle` with `replacement`.
fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if needle_lower.is_empty() {
        return haystack.to_string();
    }
    let mut result = String::with_capacity(haystack.len());
    let mut start = 0;
    while let Some(rel) = hay_lower[start..].find(&needle_lower) {
        let idx = start + rel;
        result.push_str(&haystack[start..idx]);
        result.push_str(replacement);
        start = idx + needle_lower.len();
    }
    result.push_str(&haystack[start..]);
    result
}

/// Redact generic `X:\Users\<name>` segments (including JSON-escaped `\\`) into `X:\Users\<USER>`.
fn scrub_users_segments(input: &str) -> String {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let rem = &lower[i..];
        let matched = if rem.starts_with("\\users\\\\") || rem.starts_with("\\users\\") {
            let prefix_len = if rem.starts_with("\\users\\\\") { 8 } else { 7 };
            Some(prefix_len)
        } else if rem.starts_with("/users/") {
            Some(7)
        } else {
            None
        };
        if let Some(plen) = matched {
            let user_start = i + plen;
            let rest = &input[user_start..];
            let user_end_rel = rest
                .find(|c: char| matches!(c, '\\' | '/' | '"' | '\'' | ' ' | '\t' | '\r' | '\n' | ':' | ')'))
                .unwrap_or(rest.len());
            if user_end_rel > 0 {
                let user = &rest[..user_end_rel];
                if !user.eq_ignore_ascii_case("public") && !user.eq_ignore_ascii_case("default") {
                    out.push_str(&input[i..user_start]);
                    out.push_str("<USER>");
                    i = user_start + user_end_rel;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn log(level: &str, msg: &str) {
    let line_body = |component: &str| format!("{} [{}] [{}] {}\n", timestamp(now_secs()), level, component, msg);
    if let Some(m) = SINK.get() {
        if let Ok(sink) = m.lock() {
            if let Ok(meta) = fs::metadata(&sink.path) {
                if meta.len() > MAX_BYTES {
                    let _ = fs::rename(&sink.path, sink.path.with_extension("log.1"));
                }
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&sink.path) {
                let _ = f.write_all(line_body(sink.component).as_bytes());
            }
        }
    }
    eprint!("{}", line_body("-"));
}

#[macro_export]
macro_rules! nc_info { ($($t:tt)*) => { $crate::logging::log("INFO", &format!($($t)*)) } }
#[macro_export]
macro_rules! nc_warn { ($($t:tt)*) => { $crate::logging::log("WARN", &format!($($t)*)) } }
#[macro_export]
macro_rules! nc_error { ($($t:tt)*) => { $crate::logging::log("ERROR", &format!($($t)*)) } }

/// Return the last `max_lines` lines of a log file (empty string if missing).
pub fn tail(path: &Path, max_lines: usize) -> String {
    match fs::read_to_string(path) {
        Ok(s) => {
            let lines: Vec<&str> = s.lines().collect();
            let start = lines.len().saturating_sub(max_lines);
            lines[start..].join("\n")
        }
        Err(e) => format!("(could not read {}: {})", path.display(), e),
    }
}

/// Filter log text down to high-signal debugging lines (`WARN`, `ERROR`, `PANIC`,
/// and the last 10 lines for immediate context) while collapsing consecutive
/// identical entries after stripping the leading timestamp.
pub fn compact_log(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let tail_start = lines.len().saturating_sub(10);
    let mut selected: Vec<&str> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let is_important = line.contains("[ERROR]")
            || line.contains("[WARN]")
            || line.contains("[PANIC]")
            || line.contains("service starting")
            || line.contains("service stopping")
            || line.contains("BLOCK ")
            || line.contains("UNBLOCK ")
            || line.contains("RECOVERY")
            || line.contains("ROLLBACK");
        if is_important || idx >= tail_start {
            selected.push(*line);
        }
    }
    // Collapse consecutive duplicate message bodies (ignoring the 20-char UTC timestamp prefix).
    fn body_of(s: &str) -> &str {
        s.get(21..).unwrap_or(s)
    }
    let mut collapsed: Vec<String> = Vec::new();
    let mut i = 0;
    while i < selected.len() {
        let body = body_of(selected[i]);
        let mut j = i + 1;
        while j < selected.len() && body_of(selected[j]) == body {
            j += 1;
        }
        let count = j - i;
        if count > 1 {
            collapsed.push(format!("{} (repeated {}x)", selected[j - 1], count));
        } else {
            collapsed.push(selected[i].to_string());
        }
        i = j;
    }
    let start = collapsed.len().saturating_sub(max_lines);
    collapsed[start..].join("\n")
}

/// Read a log file and return a compact high-signal subset suitable for crash reports.
pub fn compact_tail(path: &Path, max_lines: usize) -> String {
    match fs::read_to_string(path) {
        Ok(s) => compact_log(&s, max_lines),
        Err(e) => format!("(could not read {}: {})", path.display(), e),
    }
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// UTC `YYYY-MM-DD HH:MM:SS` without pulling in a date crate.
pub fn timestamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_known_timestamps() {
        assert_eq!(timestamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(timestamp(1_700_000_000), "2023-11-14 22:13:20Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29 00:00:00Z");
    }

    #[test]
    fn scrubs_user_home_paths() {
        let sample = r"opened C:\Users\Alice\AppData\Local\Ephemeter\logs\ui.log and C:\Users\Public\shared.txt";
        let scrubbed = scrub_users_segments(sample);
        assert!(scrubbed.contains(r"C:\Users\<USER>\AppData\Local\Ephemeter\logs\ui.log"));
        assert!(!scrubbed.contains("Alice"));
        assert!(scrubbed.contains(r"C:\Users\Public\shared.txt"));

        let json_sample = r#"{"path":"C:\\Users\\Bob\\Documents\\a.txt"}"#;
        let json_scrubbed = scrub_users_segments(json_sample);
        assert!(!json_scrubbed.contains("Bob"));
        assert!(json_scrubbed.contains("<USER>"));
    }

    #[test]
    fn compacts_and_deduplicates_log_lines() {
        let raw = [
            "2026-12-28 01:00:00Z [INFO] [service] domain WFP sync complete: 0 IP filter(s) from 0 active domain(s)",
            "2026-12-28 01:05:00Z [INFO] [service] domain WFP sync complete: 0 IP filter(s) from 0 active domain(s)",
            "2026-12-28 01:10:00Z [ERROR] [service] WFP failed: boom",
            "2026-12-28 01:15:00Z [ERROR] [service] WFP failed: boom",
            "2026-12-28 01:20:00Z [INFO] [service] routine tick",
        ]
        .join("\n");
        let out = compact_log(&raw, 20);
        assert!(out.contains("WFP failed: boom (repeated 2x)"));
    }
}
