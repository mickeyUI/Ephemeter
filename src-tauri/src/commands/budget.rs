use ephemeter_core::ipc::{self, Request};
use ephemeter_core::models::{BudgetOverview, BudgetPeriod, LimitAction};

/// Run a typed IPC call against the elevated service on a blocking thread.
async fn call_budget(req: Request) -> Result<BudgetOverview, String> {
    tauri::async_runtime::spawn_blocking(move || {
        ipc::client::call_typed::<BudgetOverview>(&req).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))?
}

/// Fetch the current global budget, per-app allocations, rolling prediction, and alerts.
#[tauri::command]
pub async fn get_budget_overview() -> Result<BudgetOverview, String> {
    call_budget(Request::BudgetOverview).await
}

/// Create or update the active global data budget.
#[tauri::command]
pub async fn set_budget(
    period: BudgetPeriod,
    limit_bytes: u64,
    warn_threshold_pct: u8,
    limit_action: LimitAction,
) -> Result<BudgetOverview, String> {
    call_budget(Request::SetBudget {
        period,
        limit_bytes,
        warn_threshold_pct,
        limit_action,
    })
    .await
}

/// Deactivate the active global data budget.
#[tauri::command]
pub async fn clear_budget() -> Result<BudgetOverview, String> {
    call_budget(Request::ClearBudget).await
}

/// Create or update a per-application allocation under the active budget.
#[tauri::command]
pub async fn set_app_allocation(
    app_key: String,
    limit_bytes: u64,
    warn_threshold_pct: u8,
    limit_action: LimitAction,
) -> Result<BudgetOverview, String> {
    call_budget(Request::SetAppAllocation {
        app_key,
        limit_bytes,
        warn_threshold_pct,
        limit_action,
    })
    .await
}

/// Remove a per-application allocation under the active budget.
#[tauri::command]
pub async fn delete_app_allocation(app_key: String) -> Result<BudgetOverview, String> {
    call_budget(Request::DeleteAppAllocation { app_key }).await
}

/// Acknowledge a usage alert by id.
#[tauri::command]
pub async fn ack_alert(id: i64) -> Result<BudgetOverview, String> {
    call_budget(Request::AckAlert { id }).await
}
