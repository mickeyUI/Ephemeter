use ephemeter_core::ipc::{self, Request};
use ephemeter_core::models::TrafficSummary;

/// Fetch measured per-application and hourly traffic totals from the elevated service.
#[tauri::command]
pub async fn get_traffic_summary(days: Option<u32>) -> Result<TrafficSummary, String> {
    let span = days.unwrap_or(7);
    tauri::async_runtime::spawn_blocking(move || {
        ipc::client::call_typed::<TrafficSummary>(&Request::TrafficSummary { days: span })
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("task failed: {e}"))?
}
