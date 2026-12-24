//! Periodic discovery loop. Every refresh it reads processes, connections and
//! the rules known to the enforcement service, builds one consistent
//! `Snapshot`, detects process start/termination by identity (pid + creation
//! time, so PID reuse is handled) and pushes everything to the frontend via
//! Tauri events.

use super::{connection_service, firewall_service, AppState};
use netcontrol_core::grouping::build_applications;
use netcontrol_core::ipc::{IpcError, ServiceStatus};
use netcontrol_core::models::{Application, Connection, NetStatus, ProcessInfo};
use netcontrol_core::windows::{elevation, processes};
use netcontrol_core::{logging, nc_error, nc_info};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

#[derive(Serialize, Clone, Default, Debug)]
pub struct Stats {
    pub running_apps: usize,
    pub blocked_apps: usize,
    pub established_connections: usize,
    pub listening_sockets: usize,
    pub total_sockets: usize,
    /// "ok" | "no_rules" | "degraded" | "service_down"
    pub protection: String,
    pub protection_detail: String,
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct ServiceInfo {
    /// "running" | "not_running"
    pub state: String,
    pub status: Option<ServiceStatus>,
    pub message: Option<String>,
    pub ui_elevated: bool,
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct Snapshot {
    pub timestamp_ms: i64,
    pub applications: Vec<Application>,
    pub connections: Vec<Connection>,
    pub stats: Stats,
    pub service: ServiceInfo,
    pub errors: Vec<String>,
    pub refresh_count: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct ProcessBrief {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct ProcessEvents {
    pub started: Vec<ProcessBrief>,
    pub terminated: Vec<ProcessBrief>,
}

fn brief(p: &ProcessInfo) -> ProcessBrief {
    ProcessBrief { pid: p.pid, name: p.name.clone(), exe_path: p.exe_path.clone() }
}

fn own_paths() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        v.push(exe.to_string_lossy().to_string());
        if let Some(d) = exe.parent() {
            v.push(d.join("netcontrol-svc.exe").to_string_lossy().to_string());
            v.push(d.join("netcontrol.exe").to_string_lossy().to_string());
        }
    }
    v
}

pub fn start_poller(app: AppHandle) {
    std::thread::Builder::new()
        .name("netcontrol-poller".into())
        .spawn(move || poll_loop(app))
        .expect("failed to start poller thread");
}

fn poll_loop(app: AppHandle) {
    let state = app.state::<Arc<AppState>>().inner().clone();
    let mut known: HashMap<String, ProcessInfo> = HashMap::new();
    let mut first = true;
    let mut count: u64 = 0;
    let mut cached_status: Option<ServiceStatus> = None;
    let own = own_paths();
    nc_info!("poller started");

    loop {
        count += 1;
        let mut errors: Vec<String> = Vec::new();

        let procs = match processes::list_processes() {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("Process discovery failed: {e}"));
                Vec::new()
            }
        };
        let mut conns = match connection_service::read_connections() {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("Connection listing failed: {e}"));
                Vec::new()
            }
        };

        // ---- start / terminate detection by (pid, creation time) identity
        let current: HashMap<String, ProcessInfo> = procs.iter().map(|p| (p.identity(), p.clone())).collect();
        if !first && errors.is_empty() {
            let started: Vec<ProcessBrief> = current.iter().filter(|(k, _)| !known.contains_key(*k)).map(|(_, p)| brief(p)).collect();
            let terminated: Vec<ProcessBrief> = known.iter().filter(|(k, _)| !current.contains_key(*k)).map(|(_, p)| brief(p)).collect();
            if !started.is_empty() || !terminated.is_empty() {
                let _ = app.emit("process-events", ProcessEvents { started, terminated });
            }
        }
        if errors.is_empty() {
            known = current;
        }
        first = false;

        // ---- rules from the enforcement service
        let (rules, service) = match firewall_service::list_rules() {
            Ok(r) => {
                if cached_status.is_none() || count % 5 == 0 {
                    cached_status = firewall_service::status().ok();
                }
                (Some(r), ServiceInfo { state: "running".into(), status: cached_status.clone(), message: None, ui_elevated: elevation::is_elevated() })
            }
            Err(e) => {
                cached_status = None;
                let msg = match &e {
                    IpcError::ServiceUnavailable => "The NetControl service is not running. Existing persistent blocks stay active in Windows, but rules cannot be shown or changed until the service is started.".to_string(),
                    other => other.to_string(),
                };
                (None, ServiceInfo { state: "not_running".into(), status: None, message: Some(msg), ui_elevated: elevation::is_elevated() })
            }
        };

        let applications = build_applications(&procs, &mut conns, rules.as_deref(), &own);
        let stats = compute_stats(&applications, &conns, rules.as_deref(), &service);
        let snapshot = Snapshot {
            timestamp_ms: logging::now_secs() * 1000,
            applications,
            connections: conns,
            stats,
            service,
            errors,
            refresh_count: count,
        };
        if let Ok(mut s) = state.snapshot.lock() {
            *s = snapshot.clone();
        }
        if let Err(e) = app.emit("snapshot", &snapshot) {
            nc_error!("emit failed: {e}");
        }

        // ---- sleep until next interval, or until woken
        let secs = state.settings().refresh_secs;
        let (m, cv) = &state.wake;
        if let Ok(mut woke) = m.lock() {
            if !*woke {
                if let Ok((g, _)) = cv.wait_timeout(woke, Duration::from_secs(secs)) {
                    woke = g;
                } else {
                    return;
                }
            }
            *woke = false;
        }
    }
}

fn compute_stats(apps: &[Application], conns: &[Connection], rules: Option<&[netcontrol_core::models::Rule]>, svc: &ServiceInfo) -> Stats {
    use netcontrol_core::models::ConnectionKind::*;
    let blocked = apps.iter().filter(|a| a.status == NetStatus::Blocked && a.rule.as_ref().map(|r| r.parent_path.is_none()).unwrap_or(false)).count();
    let (protection, detail) = match rules {
        None => ("service_down", svc.message.clone().unwrap_or_default()),
        Some(r) if r.is_empty() => ("no_rules", "No applications are blocked. Nothing is being filtered.".to_string()),
        Some(r) => {
            let bad = r.iter().filter(|x| !x.enforced).count();
            if bad > 0 {
                ("degraded", format!("{bad} rule(s) are stored but their WFP filters are missing. Open Settings → Restore, or re-block the application."))
            } else {
                ("ok", format!("All {} rule(s) are enforced by Windows Filtering Platform.", r.len()))
            }
        }
    };
    Stats {
        running_apps: apps.iter().filter(|a| a.running).count(),
        blocked_apps: blocked,
        established_connections: conns.iter().filter(|c| c.kind == Established).count(),
        listening_sockets: conns.iter().filter(|c| c.kind == Listening).count(),
        total_sockets: conns.len(),
        protection: protection.into(),
        protection_detail: detail,
    }
}
