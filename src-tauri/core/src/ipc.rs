//! UI <-> enforcement-service protocol: one JSON request line, one JSON
//! response line, over the local-only named pipe `\\.\pipe\EphemeterSvc`.

use crate::models::{BudgetPeriod, DomainAction, LimitAction, PolicyConfig, Rule};
use serde::{Deserialize, Serialize};

pub const PIPE_NAME: &str = r"\\.\pipe\EphemeterSvc";
pub const SERVICE_NAME: &str = "EphemeterSvc";

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    ListRules,
    Block {
        path: String,
        display_name: Option<String>,
        /// Executables of child/helper processes to block together with `path`.
        #[serde(default)]
        child_paths: Vec<String>,
        /// Probation window in seconds; 0 = permanent immediately.
        #[serde(default)]
        confirm_secs: u32,
    },
    Unblock { path: String },
    /// Keep a rule that is on probation.
    Confirm { path: String },
    /// Remove every Ephemeter WFP object and every stored rule.
    RecoverAll,
    ReadLog { max_lines: usize },
    /// Return measured per-application and hourly traffic totals from the service.
    TrafficSummary {
        #[serde(default)]
        days: u32,
    },
    /// Return global budget, allocations, usage prediction, and active alerts.
    BudgetOverview,
    /// Create or update the active global data budget.
    SetBudget {
        period: BudgetPeriod,
        limit_bytes: u64,
        warn_threshold_pct: u8,
        limit_action: LimitAction,
    },
    /// Deactivate the global data budget.
    ClearBudget,
    /// Set or update a per-application data allocation under the active budget.
    SetAppAllocation {
        app_key: String,
        limit_bytes: u64,
        warn_threshold_pct: u8,
        limit_action: LimitAction,
    },
    /// Remove a per-application allocation under the active budget.
    DeleteAppAllocation { app_key: String },
    /// Acknowledge a usage alert.
    AckAlert { id: i64 },
    /// Return the persisted central policy configuration and domain rules.
    PolicyState,
    /// Save the central policy configuration (mode, kill switch, default-deny, foreground).
    SetPolicyConfig { config: PolicyConfig },
    /// Add a global or per-application domain rule.
    AddDomainRule {
        app_key: Option<String>,
        domain: String,
        action: DomainAction,
        #[serde(default)]
        duration_mins: Option<u32>,
    },
    /// Delete a domain rule by id.
    DeleteDomainRule { id: i64 },
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Response {
    pub fn ok<T: Serialize>(data: T) -> Self {
        Response { ok: true, error: None, data: serde_json::to_value(data).unwrap_or_default() }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Response { ok: false, error: Some(msg.into()), data: serde_json::Value::Null }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ServiceStatus {
    pub version: String,
    pub elevated: bool,
    pub wfp_ready: bool,
    pub engine_error: Option<String>,
    pub rule_count: usize,
    pub filter_count: usize,
    pub db_path: String,
    pub log_path: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BlockResult {
    pub rules: Vec<Rule>,
    /// TCP connections (IPv4) forcibly reset right after the block.
    pub terminated_connections: u32,
    pub failed_terminations: u32,
    /// Established connections of the blocked programs still visible ~0.5s later.
    pub remaining_established: u32,
    /// Established IPv6 connections: Windows has no API to reset these; they
    /// are cut by WFP re-authorization instead and are reported here so the
    /// UI does not overclaim.
    pub remaining_ipv6: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum IpcError {
    /// Pipe does not exist: service not installed / not running.
    ServiceUnavailable,
    Io(String),
    Protocol(String),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcError::ServiceUnavailable => write!(f, "Ephemeter service is not running"),
            IpcError::Io(e) => write!(f, "service I/O error: {e}"),
            IpcError::Protocol(e) => write!(f, "service protocol error: {e}"),
        }
    }
}

#[cfg(windows)]
pub mod client {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    pub fn call(req: &Request) -> Result<Response, IpcError> {
        let mut attempts = 0;
        let file = loop {
            match OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(f) => break f,
                Err(e) => match e.raw_os_error() {
                    Some(2) | Some(3) => return Err(IpcError::ServiceUnavailable), // not found
                    Some(231) if attempts < 40 => {
                        // ERROR_PIPE_BUSY: all instances in use, retry briefly
                        attempts += 1;
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    _ => return Err(IpcError::Io(e.to_string())),
                },
            }
        };
        let mut line = serde_json::to_string(req).map_err(|e| IpcError::Protocol(e.to_string()))?;
        line.push('\n');
        (&file).write_all(line.as_bytes()).map_err(|e| IpcError::Io(e.to_string()))?;
        (&file).flush().map_err(|e| IpcError::Io(e.to_string()))?;
        let mut reader = BufReader::new(&file);
        let mut resp = String::new();
        reader.read_line(&mut resp).map_err(|e| IpcError::Io(e.to_string()))?;
        if resp.trim().is_empty() {
            return Err(IpcError::Protocol("empty response".into()));
        }
        serde_json::from_str(&resp).map_err(|e| IpcError::Protocol(e.to_string()))
    }

    /// Call and decode `data` into `T`, mapping `ok=false` to an error string.
    pub fn call_typed<T: serde::de::DeserializeOwned>(req: &Request) -> Result<T, IpcError> {
        let r = call(req)?;
        if !r.ok {
            return Err(IpcError::Protocol(r.error.unwrap_or_else(|| "unknown service error".into())));
        }
        serde_json::from_value(r.data).map_err(|e| IpcError::Protocol(e.to_string()))
    }
}

#[cfg(windows)]
pub mod server {
    use super::*;
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::windows::io::{FromRawHandle, AsRawHandle};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    /// SYSTEM + Administrators: full control. Interactive users: read/write
    /// (so the non-elevated UI can talk to the service). No network access.
    /// The service itself re-validates every request (see `policy`).
    const SDDL: PCWSTR = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");

    pub type Handler = dyn Fn(Request) -> Response + Send + Sync;

    pub fn serve(handler: Arc<Handler>, stop: Arc<AtomicBool>) -> Result<(), String> {
        let mut first = true;
        let name: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        while !stop.load(Ordering::SeqCst) {
            unsafe {
                let mut psd = PSECURITY_DESCRIPTOR::default();
                ConvertStringSecurityDescriptorToSecurityDescriptorW(SDDL, SDDL_REVISION_1, &mut psd, None)
                    .map_err(|e| format!("security descriptor: {e}"))?;
                let sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: psd.0,
                    bInheritHandle: false.into(),
                };
                let mut open_mode = PIPE_ACCESS_DUPLEX;
                if first {
                    // refuse to start if another process already owns the pipe name (squatting)
                    open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
                }
                let h = CreateNamedPipeW(
                    PCWSTR(name.as_ptr()),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    Some(&sa),
                );
                let _ = LocalFree(Some(HLOCAL(psd.0)));
                if h == INVALID_HANDLE_VALUE || h.is_invalid() {
                    return Err(format!("CreateNamedPipeW failed: {}", windows::core::Error::from_win32()));
                }
                first = false;
                let connected = ConnectNamedPipe(h, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED;
                if stop.load(Ordering::SeqCst) {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                    break;
                }
                if !connected {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                    continue;
                }
                let handler = handler.clone();
                let raw = h.0 as usize;
                std::thread::spawn(move || {
                    let handle = HANDLE(raw as *mut _);
                    let file = File::from_raw_handle(handle.0 as _);
                    handle_client(&file, &*handler);
                    let _ = FlushFileBuffers(HANDLE(file.as_raw_handle() as _));
                    let _ = DisconnectNamedPipe(HANDLE(file.as_raw_handle() as _));
                    drop(file); // closes the handle
                });
            }
        }
        Ok(())
    }

    fn handle_client(file: &File, handler: &Handler) {
        let mut line = String::new();
        let mut reader = BufReader::new(file.take(1 << 20));
        let resp = match reader.read_line(&mut line) {
            Ok(0) => return,
            Ok(_) => match serde_json::from_str::<Request>(&line) {
                Ok(req) => handler(req),
                Err(e) => Response::err(format!("bad request: {e}")),
            },
            Err(e) => Response::err(format!("read error: {e}")),
        };
        if let Ok(mut s) = serde_json::to_string(&resp) {
            s.push('\n');
            let mut w = file;
            let _ = w.write_all(s.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format_is_stable() {
        let r = Request::Block { path: "C:\\a\\b.exe".into(), display_name: None, child_paths: vec![], confirm_secs: 30 };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"cmd\":\"block\""));
        match serde_json::from_str::<Request>(&s).unwrap() {
            Request::Block { path, confirm_secs, .. } => {
                assert_eq!(path, "C:\\a\\b.exe");
                assert_eq!(confirm_secs, 30);
            }
            _ => panic!("wrong variant"),
        }
        // optional fields may be omitted by older clients
        let r: Request = serde_json::from_str(r#"{"cmd":"block","path":"C:\\x.exe","display_name":null}"#).unwrap();
        assert!(matches!(r, Request::Block { confirm_secs: 0, .. }));
        assert!(matches!(serde_json::from_str::<Request>(r#"{"cmd":"recover_all"}"#).unwrap(), Request::RecoverAll));
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"format_c"}"#).is_err());
    }

    #[test]
    fn response_helpers() {
        let ok = Response::ok(5u32);
        assert!(ok.ok && ok.data == serde_json::json!(5));
        let e = Response::err("nope");
        assert!(!e.ok && e.error.as_deref() == Some("nope"));
    }
}
