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

/// `%ProgramData%\NetControl` - owned by the service (DB + service log).
pub fn program_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("NetControl")
}

/// `%LOCALAPPDATA%\NetControl` - per-user UI data (log + settings).
pub fn local_app_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir());
    base.join("NetControl")
}

pub fn init(component: &'static str, dir: &Path, file_name: &str) -> PathBuf {
    let _ = fs::create_dir_all(dir);
    let path = dir.join(file_name);
    let _ = SINK.set(Mutex::new(Sink { component, path: path.clone() }));
    path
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
}
