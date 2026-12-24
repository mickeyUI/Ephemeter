//! Process discovery.
//!
//! * `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` enumerates every process
//!   (PID, parent PID, image name) - this works for all processes, including
//!   protected ones.
//! * `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`
//!   + `GetProcessTimes` give the full path and creation time. This is allowed
//!   for most processes from a standard-user token, but NOT for protected
//!   processes (System, Registry, some AV/EDR) and other users' processes when
//!   not elevated. Those are returned with `exe_path = None` and
//!   `start_time = 0` and are shown as "path not accessible".
//! * The creation time is what protects against PID reuse: identity is
//!   `(pid, start_time)`.

use crate::models::ProcessInfo;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

struct Opened(HANDLE);
impl Drop for Opened {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_query(pid: u32) -> Option<Opened> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().map(Opened) }
}

fn image_path(h: &Opened) -> Option<String> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn creation_time(h: &Opened) -> u64 {
    let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    unsafe {
        if GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u).is_ok() {
            return ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64;
        }
    }
    0
}

/// Full image path for a PID (None if inaccessible or the process is gone).
pub fn image_path_for_pid(pid: u32) -> Option<String> {
    let h = open_query(pid)?;
    image_path(&h)
}

/// Creation time + image path in one open; used by the service to double check
/// PID ownership before resetting connections.
pub fn identity_for_pid(pid: u32) -> Option<(String, u64)> {
    let h = open_query(pid)?;
    Some((image_path(&h)?, creation_time(&h)))
}

static DISPLAY_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

/// FileDescription from the executable's version resource, cached per path.
pub fn display_name_for_path(path: &str) -> Option<String> {
    let cache = DISPLAY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().ok()?.get(path) {
        return v.clone();
    }
    let v = read_file_description(path);
    if let Ok(mut c) = cache.lock() {
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(path.to_string(), v.clone());
    }
    v
}

fn read_file_description(path: &str) -> Option<String> {
    let wpath = wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wpath.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(wpath.as_ptr()), None, size, data.as_mut_ptr() as *mut _).ok()?;

        // Preferred translation, falling back to common English code pages.
        let mut candidates: Vec<String> = Vec::new();
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let tq = wide("\\VarFileInfo\\Translation");
        if VerQueryValueW(data.as_ptr() as *const _, PCWSTR(tq.as_ptr()), &mut ptr, &mut len).as_bool() && len >= 4 {
            let words = std::slice::from_raw_parts(ptr as *const u16, (len / 2) as usize);
            for pair in words.chunks(2) {
                if pair.len() == 2 {
                    candidates.push(format!("{:04x}{:04x}", pair[0], pair[1]));
                }
            }
        }
        candidates.push("040904b0".into());
        candidates.push("040904e4".into());
        for c in candidates {
            for field in ["FileDescription", "ProductName"] {
                let q = wide(&format!("\\StringFileInfo\\{}\\{}", c, field));
                let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
                let mut l = 0u32;
                if VerQueryValueW(data.as_ptr() as *const _, PCWSTR(q.as_ptr()), &mut p, &mut l).as_bool() && l > 1 {
                    let s = from_wide(std::slice::from_raw_parts(p as *const u16, l as usize));
                    let s = s.trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

/// Enumerate all processes. Never fails per-process: inaccessible ones are
/// returned with `exe_path = None`.
pub fn list_processes() -> Result<Vec<ProcessInfo>, String> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|e| format!("CreateToolhelp32Snapshot: {e}"))?;
        let _guard = Opened(snap);
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snap, &mut entry).is_err() {
            return Err("Process32FirstW failed".into());
        }
        loop {
            let name = from_wide(&entry.szExeFile);
            let pid = entry.th32ProcessID;
            let (exe_path, start_time) = match open_query(pid) {
                Some(h) => (image_path(&h), creation_time(&h)),
                None => (None, 0),
            };
            let display_name = exe_path.as_deref().and_then(display_name_for_path);
            let name = if pid == 0 { "System Idle Process".to_string() } else { name };
            out.push(ProcessInfo { pid, ppid: entry.th32ParentProcessID, name, exe_path, display_name, start_time });
            if Process32NextW(snap, &mut entry).is_err() {
                break;
            }
        }
    }
    // Idle process (PID 0) is not an application.
    out.retain(|p| p.pid != 0);
    Ok(out)
}

/// Executable paths of all live descendants of `root_pids`, verified with the
/// process start time so a reused PID/PPID is not mistaken for a child
/// (a child must have been created after its parent).
pub fn descendant_exe_paths(all: &[ProcessInfo], root_pids: &[u32]) -> Vec<String> {
    let by_pid: HashMap<u32, &ProcessInfo> = all.iter().map(|p| (p.pid, p)).collect();
    let mut frontier: Vec<u32> = root_pids.to_vec();
    let mut seen: std::collections::HashSet<u32> = frontier.iter().cloned().collect();
    let mut paths = Vec::new();
    while let Some(parent) = frontier.pop() {
        let parent_start = by_pid.get(&parent).map(|p| p.start_time).unwrap_or(0);
        for p in all {
            if p.ppid == parent && !seen.contains(&p.pid) && (parent_start == 0 || p.start_time >= parent_start) {
                seen.insert(p.pid);
                frontier.push(p.pid);
                if let Some(path) = &p.exe_path {
                    if !paths.contains(path) {
                        paths.push(path.clone());
                    }
                }
            }
        }
    }
    paths
}
