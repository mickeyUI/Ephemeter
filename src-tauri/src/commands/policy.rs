use ephemeter_core::ipc::{self, Request};
use ephemeter_core::models::{DomainAction, ForegroundApp, PolicyConfig, PolicyState};
use ephemeter_core::windows::foreground;

/// Run a typed policy IPC call against the elevated service on a blocking thread.
async fn call_policy(req: Request) -> Result<PolicyState, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ipc::client::call_typed::<PolicyState>(&req).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))?
}

/// Fetch the current central policy configuration and persisted domain rules.
#[tauri::command]
pub async fn get_policy_state() -> Result<PolicyState, String> {
    call_policy(Request::PolicyState).await
}

/// Persist updated operating mode, kill switch, default-deny, and foreground-only settings.
#[tauri::command]
pub async fn set_policy_config(config: PolicyConfig) -> Result<PolicyState, String> {
    call_policy(Request::SetPolicyConfig { config }).await
}

/// Add a global or per-application domain allow/block rule.
#[tauri::command]
pub async fn add_domain_rule(
    app_key: Option<String>,
    domain: String,
    action: DomainAction,
    duration_mins: Option<u32>,
) -> Result<PolicyState, String> {
    call_policy(Request::AddDomainRule {
        app_key,
        domain,
        action,
        duration_mins,
    })
    .await
}

/// Delete a persisted domain rule by id.
#[tauri::command]
pub async fn delete_domain_rule(id: i64) -> Result<PolicyState, String> {
    call_policy(Request::DeleteDomainRule { id }).await
}

/// Detect the currently focused Windows application from the UI's desktop session.
#[tauri::command]
pub fn get_foreground_app() -> ForegroundApp {
    foreground::current_foreground_app()
}
