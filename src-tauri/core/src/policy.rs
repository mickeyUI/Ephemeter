//! Safety policy: decides which executables NetControl will refuse to block.
//!
//! Rationale: a per-application block can only cut off the applications it
//! names, so the way to "disconnect the whole computer" is to block something
//! the OS (or NetControl itself) needs to function. We therefore refuse:
//!   * anything inside the Windows directory (svchost.exe, lsass.exe, DNS
//!     client host, BITS, Windows Update, the firewall service, ...)
//!   * NetControl's own executables (UI + service) - needed for recovery
//!   * Windows Defender / Security components
//!   * non-absolute paths, non-.exe files, and path traversal.
//!
//! This check runs inside the elevated service, so a compromised or buggy UI
//! cannot bypass it.

/// Lower-case, backslash-separated path without `\\?\` prefix.
pub fn normalize(path: &str) -> String {
    let mut p = path.trim().replace('/', "\\");
    if let Some(rest) = p.strip_prefix("\\\\?\\") {
        if !rest.starts_with("UNC\\") {
            p = rest.to_string();
        }
    }
    while p.ends_with('\\') {
        p.pop();
    }
    p.to_lowercase()
}

pub fn windows_dir() -> String {
    let w = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("windir"))
        .unwrap_or_else(|_| "C:\\Windows".to_string());
    normalize(&w)
}

fn file_name(norm: &str) -> &str {
    norm.rsplit('\\').next().unwrap_or(norm)
}

pub const PROTECTED_FILE_NAMES: &[&str] = &[
    "netcontrol.exe",
    "netcontrol-svc.exe",
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "system",
    "dns.exe",
    "dnscache.exe",
    "msmpeng.exe",
    "nissrv.exe",
];

/// `own_paths`: absolute paths of NetControl binaries (normalized or not).
pub fn check_blockable(path: &str, own_paths: &[String]) -> Result<(), String> {
    check_blockable_with(path, own_paths, &windows_dir())
}

pub fn check_blockable_with(path: &str, own_paths: &[String], windir: &str) -> Result<(), String> {
    let n = normalize(path);
    let is_drive = n.len() > 3 && n.as_bytes()[1] == b':' && n.as_bytes()[2] == b'\\' && n.as_bytes()[0].is_ascii_alphabetic();
    let is_unc = n.starts_with("\\\\") && !n.starts_with("\\\\.\\") && !n.starts_with("\\\\?\\");
    if !(is_drive || is_unc) {
        return Err("Executable path must be an absolute Windows path.".into());
    }
    if n.split('\\').any(|seg| seg == ".." || seg == ".") {
        return Err("Executable path must not contain '.' or '..' segments.".into());
    }
    if !n.ends_with(".exe") {
        return Err("Only .exe files can be blocked.".into());
    }
    let wd = normalize(windir);
    if n == wd || n.starts_with(&format!("{}\\", wd)) {
        return Err("Programs inside the Windows directory are protected: blocking them can break DNS, DHCP, Windows Update or the firewall itself.".into());
    }
    if own_paths.iter().any(|p| normalize(p) == n) {
        return Err("NetControl's own executables cannot be blocked (they are required for recovery).".into());
    }
    let name = file_name(&n);
    if PROTECTED_FILE_NAMES.contains(&name) {
        return Err(format!("'{}' is a protected system/NetControl component and cannot be blocked.", name));
    }
    if n.contains("\\windows defender\\") || n.contains("\\windows security\\") {
        return Err("Windows Security components are protected and cannot be blocked.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const W: &str = "C:\\Windows";

    #[test]
    fn allows_normal_apps() {
        assert!(check_blockable_with("C:\\Program Files\\Foo\\foo.exe", &[], W).is_ok());
        assert!(check_blockable_with("c:/users/me/AppData/Local/test/server.EXE", &[], W).is_ok());
        assert!(check_blockable_with("\\\\?\\C:\\Tools\\x.exe", &[], W).is_ok());
    }

    #[test]
    fn rejects_windows_dir_and_lookalikes() {
        assert!(check_blockable_with("C:\\Windows\\System32\\svchost.exe", &[], W).is_err());
        assert!(check_blockable_with("c:\\windows\\notepad.exe", &[], W).is_err());
        // a sibling directory that merely starts with "windows" is fine
        assert!(check_blockable_with("C:\\WindowsApps2\\a.exe", &[], W).is_ok());
    }

    #[test]
    fn rejects_bad_paths() {
        assert!(check_blockable_with("notepad.exe", &[], W).is_err());
        assert!(check_blockable_with("C:\\a\\..\\Windows\\x.exe", &[], W).is_err());
        assert!(check_blockable_with("C:\\a\\b.dll", &[], W).is_err());
        assert!(check_blockable_with("\\\\.\\pipe\\x.exe", &[], W).is_err());
    }

    #[test]
    fn rejects_own_and_defender() {
        assert!(check_blockable_with("D:\\apps\\NetControl\\netcontrol-svc.exe", &[], W).is_err());
        assert!(check_blockable_with("D:\\x\\renamed.exe", &["d:\\x\\Renamed.exe".into()], W).is_err());
        assert!(check_blockable_with("C:\\Program Files\\Windows Defender\\foo.exe", &[], W).is_err());
    }
}
