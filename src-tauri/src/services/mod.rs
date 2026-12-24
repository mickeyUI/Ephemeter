pub mod application_service;
pub mod connection_service;
pub mod firewall_service;

use application_service::Snapshot;
use netcontrol_core::logging;
use serde::{Deserialize, Serialize};
use std::sync::{Condvar, Mutex};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
    /// Seconds between process/connection refreshes (1..=60).
    pub refresh_secs: u64,
    /// Probation window for new blocks in seconds; 0 disables auto-rollback.
    pub confirm_secs: u32,
    /// Also block executables of child processes currently running under the app.
    pub include_children: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { refresh_secs: 3, confirm_secs: 30, include_children: false }
    }
}

impl Settings {
    fn path() -> std::path::PathBuf {
        logging::local_app_dir().join("settings.json")
    }
    pub fn load() -> Settings {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str::<Settings>(&s).ok())
            .map(|mut s| {
                s.refresh_secs = s.refresh_secs.clamp(1, 60);
                s.confirm_secs = s.confirm_secs.min(600);
                s
            })
            .unwrap_or_default()
    }
    pub fn save(&self) -> Result<(), String> {
        let p = Self::path();
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        std::fs::write(p, serde_json::to_string_pretty(self).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }
}

pub struct AppState {
    pub snapshot: Mutex<Snapshot>,
    pub settings: Mutex<Settings>,
    /// Set to true to wake the poller immediately.
    pub wake: (Mutex<bool>, Condvar),
}

impl AppState {
    pub fn new() -> Self {
        AppState { snapshot: Mutex::new(Snapshot::default()), settings: Mutex::new(Settings::load()), wake: (Mutex::new(false), Condvar::new()) }
    }

    pub fn request_refresh(&self) {
        let (m, c) = &self.wake;
        if let Ok(mut g) = m.lock() {
            *g = true;
            c.notify_all();
        }
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().map(|s| s.clone()).unwrap_or_default()
    }
}
