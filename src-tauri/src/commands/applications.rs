use crate::services::application_service::Snapshot;
use crate::services::{AppState, Settings};
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub fn get_snapshot(state: State<'_, Arc<AppState>>) -> Snapshot {
    state.snapshot.lock().map(|s| s.clone()).unwrap_or_default()
}

#[tauri::command]
pub fn refresh_now(state: State<'_, Arc<AppState>>) {
    state.request_refresh();
}

#[tauri::command]
pub fn get_settings(state: State<'_, Arc<AppState>>) -> Settings {
    state.settings()
}

#[tauri::command]
pub fn set_settings(state: State<'_, Arc<AppState>>, settings: Settings) -> Result<Settings, String> {
    let clean = Settings {
        refresh_secs: settings.refresh_secs.clamp(1, 60),
        confirm_secs: settings.confirm_secs.min(600),
        include_children: settings.include_children,
    };
    clean.save()?;
    if let Ok(mut s) = state.settings.lock() {
        *s = clean.clone();
    }
    state.request_refresh();
    Ok(clean)
}
