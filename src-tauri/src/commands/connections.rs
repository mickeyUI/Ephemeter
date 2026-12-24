use crate::services::AppState;
use netcontrol_core::models::Connection;
use std::sync::Arc;
use tauri::State;

/// Connections from the most recent refresh, optionally limited to one application.
#[tauri::command]
pub fn get_connections(state: State<'_, Arc<AppState>>, app_id: Option<String>) -> Vec<Connection> {
    let snap = state.snapshot.lock().map(|s| s.clone()).unwrap_or_default();
    match app_id {
        Some(id) => snap.connections.into_iter().filter(|c| c.app_id.as_deref() == Some(id.as_str())).collect(),
        None => snap.connections,
    }
}
