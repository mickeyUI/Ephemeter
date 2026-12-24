//! UI-side client for the elevated enforcement service. The UI never touches
//! WFP itself; it only sends validated requests over the named pipe.

use netcontrol_core::ipc::{client, BlockResult, IpcError, Request, ServiceStatus, SERVICE_NAME};
use netcontrol_core::models::Rule;
use netcontrol_core::windows::elevation;
use netcontrol_core::{nc_info, nc_warn};
use std::path::PathBuf;

pub fn list_rules() -> Result<Vec<Rule>, IpcError> {
    client::call_typed(&Request::ListRules)
}

pub fn status() -> Result<ServiceStatus, IpcError> {
    client::call_typed(&Request::Status)
}

pub fn block(path: String, display_name: Option<String>, child_paths: Vec<String>, confirm_secs: u32) -> Result<BlockResult, String> {
    client::call_typed(&Request::Block { path, display_name, child_paths, confirm_secs }).map_err(friendly)
}

pub fn unblock(path: String) -> Result<Vec<String>, String> {
    client::call_typed(&Request::Unblock { path }).map_err(friendly)
}

pub fn confirm(path: String) -> Result<(), String> {
    client::call_typed::<serde_json::Value>(&Request::Confirm { path }).map(|_| ()).map_err(friendly)
}

pub fn read_service_log(max_lines: usize) -> Result<String, IpcError> {
    client::call_typed(&Request::ReadLog { max_lines })
}

pub fn friendly(e: IpcError) -> String {
    match e {
        IpcError::ServiceUnavailable => format!(
            "The NetControl service ('{SERVICE_NAME}') is not running, so rules cannot be changed. Open Settings → Install / start service (needs administrator approval)."
        ),
        IpcError::Protocol(m) => m,
        IpcError::Io(m) => format!("Could not talk to the NetControl service: {m}"),
    }
}

fn service_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let p = exe.parent().ok_or("no parent directory")?.join("netcontrol-svc.exe");
    if p.is_file() {
        Ok(p)
    } else {
        Err(format!("netcontrol-svc.exe was not found next to the application ({}). Build it with `cargo build -p netcontrol-service`.", p.display()))
    }
}

/// Launch an elevated console that runs `netcontrol-svc <args>` and waits for a key,
/// so the user can read the result. The UAC prompt is the permission boundary.
fn run_svc_elevated(args: &str) -> Result<(), String> {
    let svc = service_exe()?;
    let cmdline = format!("/c \"\"{}\" {} & pause\"", svc.display(), args);
    nc_info!("launching elevated: netcontrol-svc {args}");
    elevation::run_elevated("cmd.exe", &cmdline)
}

pub fn install_service() -> Result<String, String> {
    // Development builds run from target\debug (not under Program Files); allow it there only.
    let args = if cfg!(debug_assertions) { "install --allow-unsafe-path" } else { "install" };
    run_svc_elevated(args)?;
    Ok("An elevated window was opened to install the service. Approve the UAC prompt, then wait for the status to turn green.".into())
}

/// Remove all NetControl rules. Prefers the service; falls back to an elevated CLI run.
pub fn recover() -> Result<String, String> {
    match client::call_typed::<u32>(&Request::RecoverAll) {
        Ok(n) => Ok(format!("Removed {n} NetControl filter(s) and all stored rules. Normal network access is restored.")),
        Err(IpcError::ServiceUnavailable) => {
            nc_warn!("service unavailable - falling back to elevated CLI recovery");
            run_svc_elevated("recover")?;
            Ok("Service not running: an elevated recovery window was opened. Approve the UAC prompt; it removes every NetControl rule directly from Windows Filtering Platform.".into())
        }
        Err(e) => Err(friendly(e)),
    }
}
