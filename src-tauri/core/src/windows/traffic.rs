//! Real-time per-application network traffic collector backed by Windows ETW
//! (`Microsoft-Windows-Kernel-Network`).
//!
//! Why ETW instead of a custom kernel driver:
//! - Ships built-in on Windows 10/11 (no driver signing required).
//! - Reports exact TCP/UDP send & receive payload byte counts along with the
//!   owning PID directly from the kernel network stack.
//! - Uses a dedicated named session (`EphemeterNetTrace`) so it does not
//!   conflict with other tools consuming the singleton `NT Kernel Logger`.
//!
//! Only send/receive opcodes are counted (10/11 TCPv4, 26/27 TCPv6, 42/43 UDPv4,
//! 58/59 UDPv6); retransmits/connect/disconnect events are ignored to avoid
//! double-counting. Requires administrator / LocalSystem privileges.

use crate::logging::now_secs;
use crate::policy::normalize;
use crate::{nc_error, nc_info, nc_warn};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Human-readable description of this traffic measurement source.
pub const METHOD_LABEL: &str = "ETW (Microsoft-Windows-Kernel-Network)";

/// Bucket granularity stored in SQLite `traffic_usage`.
pub const BUCKET_SECS: i64 = 60;

const SESSION_NAME: &str = "EphemeterNetTrace";
const LOGGER_NAME_BUF_BYTES: usize = 512;

/// `Microsoft-Windows-Kernel-Network` provider GUID:
/// `{7dd42a49-5329-4832-8dfd-43d979153a88}`
const KERNEL_NETWORK_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

/// Shared state touched from the ETW callback thread.
struct CollectorState {
    /// Accumulated `(app_key, bucket_start) -> (rx_bytes, tx_bytes)` not yet flushed to SQLite.
    buckets: HashMap<(String, i64), (u64, u64)>,
    /// Short-lived PID -> `(app_key, cached_at)` cache to minimize `OpenProcess` calls.
    pid_cache: HashMap<u32, (String, Instant)>,
    /// True once `ProcessTrace` is running.
    active: bool,
    /// Last fatal error if the ETW session could not start or stopped unexpectedly.
    error: Option<String>,
}

static GLOBAL_STATE: OnceLock<Arc<Mutex<CollectorState>>> = OnceLock::new();

/// Active handle to the running ETW collector thread and trace session.
pub struct TrafficCollector {
    state: Arc<Mutex<CollectorState>>,
    stop: Arc<AtomicBool>,
    session_name_w: Vec<u16>,
    thread: Option<JoinHandle<()>>,
}

/// Convert a Rust string into a NUL-terminated UTF-16 vector.
fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Allocate an 8-byte-aligned `EVENT_TRACE_PROPERTIES` buffer with trailing space for the logger name.
fn alloc_trace_properties() -> Vec<u64> {
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_bytes = props_size + LOGGER_NAME_BUF_BYTES;
    let words = (total_bytes + 7) / 8;
    let mut buf = vec![0u64; words];
    let ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*ptr).Wnode.BufferSize = total_bytes as u32;
        (*ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*ptr).Wnode.ClientContext = 1; // QPC clock resolution
        (*ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*ptr).LoggerNameOffset = props_size as u32;
    }
    buf
}

/// Resolve a PID to a normalized executable path, falling back to `pid:<pid>` if inaccessible.
fn resolve_pid_key(pid: u32, cache: &mut HashMap<u32, (String, Instant)>) -> String {
    if pid == 0 {
        return "system:idle".to_string();
    }
    if pid == 4 {
        return "system:kernel".to_string();
    }
    let now = Instant::now();
    if let Some((key, at)) = cache.get(&pid) {
        if now.duration_since(*at) < Duration::from_secs(30) {
            return key.clone();
        }
    }
    let key = query_process_image(pid)
        .map(|p| normalize(&p))
        .unwrap_or_else(|| format!("pid:{pid}"));
    // Bound cache size on long-running machines.
    if cache.len() > 2048 {
        cache.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(30));
    }
    cache.insert(pid, (key.clone(), now));
    key
}

/// Query the full Win32 executable path of `pid` using `PROCESS_QUERY_LIMITED_INFORMATION`.
fn query_process_image(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

/// Classify a `Microsoft-Windows-Kernel-Network` event opcode as `(is_rx, is_tx)`.
/// Only payload send/receive opcodes are counted; retransmits and control events are ignored.
fn classify_opcode(opcode: u8) -> Option<bool> {
    match opcode {
        // Return Some(false) for TX (send), Some(true) for RX (receive).
        10 | 26 | 42 | 58 => Some(false), // TCPv4/v6, UDPv4/v6 Send
        11 | 27 | 43 | 59 => Some(true),  // TCPv4/v6, UDPv4/v6 Recv
        _ => None,
    }
}

/// C callback invoked by `ProcessTrace` for each incoming ETW event record.
unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.EventHeader.ProviderId != KERNEL_NETWORK_PROVIDER {
        return;
    }
    let Some(is_rx) = classify_opcode(rec.EventHeader.EventDescriptor.Opcode) else {
        return;
    };
    if rec.UserData.is_null() || rec.UserDataLength < 8 {
        return;
    }
    let data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
    if size == 0 {
        return;
    }

    let Some(state) = GLOBAL_STATE.get() else {
        return;
    };
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let app_key = resolve_pid_key(pid, &mut guard.pid_cache);
    let now = now_secs();
    let bucket_start = now - (now % BUCKET_SECS);
    let entry = guard.buckets.entry((app_key, bucket_start)).or_insert((0, 0));
    if is_rx {
        entry.0 = entry.0.saturating_add(size);
    } else {
        entry.1 = entry.1.saturating_add(size);
    }
}

/// Stop any existing ETW session with `SESSION_NAME` so restarts recover cleanly.
fn stop_session(session_name_w: &[u16]) {
    let mut buf = alloc_trace_properties();
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PWSTR(session_name_w.as_ptr() as *mut u16),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

impl TrafficCollector {
    /// Start the ETW `EphemeterNetTrace` session and spawn its consumer thread.
    /// Never fails hard — if ETW is unavailable, `status()` reports `active = false` and the error.
    pub fn start() -> Self {
        let state = GLOBAL_STATE
            .get_or_init(|| {
                Arc::new(Mutex::new(CollectorState {
                    buckets: HashMap::new(),
                    pid_cache: HashMap::new(),
                    active: false,
                    error: None,
                }))
            })
            .clone();
        let stop = Arc::new(AtomicBool::new(false));
        let session_name_w = wide_null(SESSION_NAME);

        // Reset state on restart.
        {
            let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
            g.active = false;
            g.error = None;
        }

        // Clean up any orphaned session left by a previous crash.
        stop_session(&session_name_w);

        let mut props_buf = alloc_trace_properties();
        let props = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

        let start_rc = unsafe {
            StartTraceW(
                &mut session_handle,
                PWSTR(session_name_w.as_ptr() as *mut u16),
                props,
            )
        };
        if start_rc != ERROR_SUCCESS && start_rc != ERROR_ALREADY_EXISTS {
            let msg = format!("StartTraceW failed (Win32 error {})", start_rc.0);
            nc_warn!("traffic monitor unavailable: {msg}");
            let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
            g.error = Some(msg);
            drop(g);
            return Self { state, stop, session_name_w, thread: None };
        }

        let enable_params = ENABLE_TRACE_PARAMETERS {
            Version: 2, // ENABLE_TRACE_PARAMETERS_VERSION_2
            ..Default::default()
        };
        let enable_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                Some(&enable_params),
            )
        };
        if enable_rc != ERROR_SUCCESS {
            let msg = format!("EnableTraceEx2 failed (Win32 error {})", enable_rc.0);
            nc_warn!("traffic monitor unavailable: {msg}");
            stop_session(&session_name_w);
            let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
            g.error = Some(msg);
            drop(g);
            return Self { state, stop, session_name_w, thread: None };
        }

        let state_bg = state.clone();
        let stop_bg = stop.clone();
        let name_bg = session_name_w.clone();
        let thread = std::thread::Builder::new()
            .name("ephemeter-etw".into())
            .spawn(move || {
                let mut logfile = EVENT_TRACE_LOGFILEW::default();
                logfile.LoggerName = PWSTR(name_bg.as_ptr() as *mut u16);
                logfile.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);

                let trace_handle = unsafe { OpenTraceW(&mut logfile) };
                if trace_handle.Value == u64::MAX {
                    let err = windows::core::Error::from_win32();
                    let msg = format!("OpenTraceW failed: {err}");
                    nc_error!("traffic monitor: {msg}");
                    let mut g = state_bg.lock().unwrap_or_else(|p| p.into_inner());
                    g.active = false;
                    g.error = Some(msg);
                    return;
                }

                {
                    let mut g = state_bg.lock().unwrap_or_else(|p| p.into_inner());
                    g.active = true;
                    g.error = None;
                }
                nc_info!("traffic monitor started ({METHOD_LABEL})");

                let handles = [PROCESSTRACE_HANDLE { Value: trace_handle.Value }];
                let rc = unsafe { ProcessTrace(&handles, None, None) };
                unsafe {
                    let _ = CloseTrace(trace_handle);
                }

                let mut g = state_bg.lock().unwrap_or_else(|p| p.into_inner());
                g.active = false;
                if !stop_bg.load(Ordering::SeqCst) && rc != WIN32_ERROR(0) {
                    let msg = format!("ProcessTrace exited (Win32 error {})", rc.0);
                    nc_warn!("traffic monitor stopped: {msg}");
                    g.error = Some(msg);
                } else {
                    nc_info!("traffic monitor stopped cleanly");
                }
            })
            .ok();

        Self { state, stop, session_name_w, thread }
    }

    /// Return `(active, error)` reflecting whether ETW capture is currently running.
    pub fn status(&self) -> (bool, Option<String>) {
        let g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (g.active, g.error.clone())
    }

    /// Drain all buffered `(app_key, bucket_start, bucket_secs, rx_bytes, tx_bytes)` deltas.
    pub fn drain_deltas(&self) -> Vec<(String, i64, i64, u64, u64)> {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        g.buckets
            .drain()
            .map(|((app_key, bucket_start), (rx, tx))| (app_key, bucket_start, BUCKET_SECS, rx, tx))
            .collect()
    }

    /// Stop the ETW session and wait for the consumer thread to exit.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        stop_session(&self.session_name_w);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TrafficCollector {
    fn drop(&mut self) {
        self.stop();
    }
}
