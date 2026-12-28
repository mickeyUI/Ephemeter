use crate::services::{firewall_service, AppState};
use ephemeter_core::ipc::BlockResult;
use ephemeter_core::windows::processes;
use ephemeter_core::{logging, nc_info};
use std::sync::Arc;
use tauri::State;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| format!("task failed: {e}"))?
}

fn find_app(state: &AppState, app_id: &str) -> Result<ephemeter_core::models::Application, String> {
    let snap = state.snapshot.lock().map_err(|_| "state poisoned".to_string())?;
    snap.applications.iter().find(|a| a.id == app_id).cloned().ok_or_else(|| "Application not found (it may have just exited). Refresh and try again.".to_string())
}

#[tauri::command]
pub async fn block_application(state: State<'_, Arc<AppState>>, app_id: String, include_children: bool) -> Result<BlockResult, String> {
    let app = find_app(&state, &app_id)?;
    let settings = state.settings();
    let path = app.exe_path.clone().ok_or_else(|| app.cannot_block_reason.clone().unwrap_or_else(|| "Executable path unknown.".into()))?;
    if !app.can_block {
        return Err(app.cannot_block_reason.clone().unwrap_or_else(|| "This application cannot be blocked.".into()));
    }
    let name = app.display_name.clone();
    let pids = app.pids.clone();
    let result = blocking(move || {
        let child_paths = if include_children {
            // fresh process list so PIDs/parents are current; start-time check inside
            let all = processes::list_processes()?;
            processes::descendant_exe_paths(&all, &pids)
        } else {
            vec![]
        };
        nc_info!("UI: block '{}' ({}), children={}", name, path, child_paths.len());
        firewall_service::block(path, Some(name), child_paths, settings.confirm_secs)
    })
    .await;
    state.request_refresh();
    result
}

#[tauri::command]
pub async fn unblock_application(state: State<'_, Arc<AppState>>, app_id: String) -> Result<(), String> {
    let app = find_app(&state, &app_id)?;
    let rule = app.rule.ok_or("This application has no block rule.")?;
    let target = rule.parent_path.clone().unwrap_or(rule.path.clone());
    let result = blocking(move || {
        nc_info!("UI: unblock {target}");
        firewall_service::unblock(target).map(|_| ())
    })
    .await;
    state.request_refresh();
    result
}

#[tauri::command]
pub async fn confirm_rule(state: State<'_, Arc<AppState>>, app_id: String) -> Result<(), String> {
    let app = find_app(&state, &app_id)?;
    let rule = app.rule.ok_or("This application has no block rule.")?;
    let target = rule.parent_path.clone().unwrap_or(rule.path.clone());
    let result = blocking(move || firewall_service::confirm(target)).await;
    state.request_refresh();
    result
}

#[tauri::command]
pub async fn install_service() -> Result<String, String> {
    blocking(firewall_service::install_service).await
}

#[tauri::command]
pub async fn recover_now(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let r = blocking(firewall_service::recover).await;
    state.request_refresh();
    r
}

/// Assemble a compact diagnostic/crash report containing app version, service
/// status, stored rules, UI errors, and high-signal log entries. When `redact`
/// is true, local Windows username/home path prefixes are scrubbed before returning.
fn build_diagnostics_bundle(snap: &crate::services::application_service::Snapshot, max_lines: usize, redact: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!("Ephemeter diagnostics - {}\n", logging::timestamp(logging::now_secs())));
    out.push_str(&format!("UI version: {}\n\n", env!("CARGO_PKG_VERSION")));
    out.push_str("== Service state ==\n");
    out.push_str(&serde_json::to_string_pretty(&snap.service).unwrap_or_default());
    out.push_str("\n\n== Rules ==\n");
    let rules: Vec<_> = snap.applications.iter().filter_map(|a| a.rule.clone()).collect();
    out.push_str(&serde_json::to_string_pretty(&rules).unwrap_or_default());
    out.push_str("\n\n== Last errors seen by UI ==\n");
    out.push_str(&snap.errors.join("\n"));
    out.push_str(&format!("\n\n== Service log (compact, max {max_lines} lines) ==\n"));
    match firewall_service::read_service_log(max_lines * 5) {
        Ok(s) => out.push_str(&logging::compact_log(&s, max_lines)),
        Err(e) => {
            out.push_str(&format!("(service unreachable: {e}; reading file directly)\n"));
            out.push_str(&logging::compact_tail(&logging::program_data_dir().join("logs").join("service.log"), max_lines));
        }
    }
    out.push_str(&format!("\n\n== UI log (compact, max {max_lines} lines) ==\n"));
    out.push_str(&logging::compact_tail(&logging::local_app_dir().join("logs").join("ui.log"), max_lines));
    if redact {
        logging::scrub_user_paths(&out)
    } else {
        out
    }
}

/// Return a compact, redacted crash/diagnostic log string for previewing and copying from Settings.
#[tauri::command]
pub async fn get_crash_log(state: State<'_, Arc<AppState>>, max_lines: Option<usize>) -> Result<String, String> {
    let snap = state.snapshot.lock().map(|s| s.clone()).unwrap_or_default();
    let lines = max_lines.unwrap_or(80).clamp(20, 500);
    blocking(move || Ok(build_diagnostics_bundle(&snap, lines, true))).await
}

/// Writes a redacted diagnostics bundle (UI log, service log, service status, rules) to Documents.
#[tauri::command]
pub async fn export_logs(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let snap = state.snapshot.lock().map(|s| s.clone()).unwrap_or_default();
    blocking(move || {
        let out = build_diagnostics_bundle(&snap, 2000, true);
        let dir = std::env::var_os("USERPROFILE").map(|p| std::path::PathBuf::from(p).join("Documents")).filter(|p| p.is_dir()).unwrap_or_else(std::env::temp_dir);
        let stamp = logging::timestamp(logging::now_secs()).replace([':', ' '], "-");
        let file = dir.join(format!("Ephemeter-diagnostics-{stamp}.txt"));
        std::fs::write(&file, out).map_err(|e| format!("could not write {}: {e}", file.display()))?;
        nc_info!("diagnostics exported to {}", file.display());
        Ok(file.to_string_lossy().to_string())
    })
    .await
}
