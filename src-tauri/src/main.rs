// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod services;

use ephemeter_core::{logging, nc_info};
use std::sync::Arc;

fn main() {
    let log = logging::init("ui", &logging::local_app_dir().join("logs"), "ui.log");
    logging::install_panic_hook();
    nc_info!("Ephemeter UI starting (log: {})", log.display());

    tauri::Builder::default()
        .manage(Arc::new(services::AppState::new()))
        .setup(|app| {
            services::application_service::start_poller(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::applications::get_snapshot,
            commands::applications::refresh_now,
            commands::applications::get_settings,
            commands::applications::set_settings,
            commands::connections::get_connections,
            commands::firewall::block_application,
            commands::firewall::unblock_application,
            commands::firewall::confirm_rule,
            commands::firewall::install_service,
            commands::firewall::recover_now,
            commands::firewall::get_crash_log,
            commands::firewall::export_logs,
            commands::traffic::get_traffic_summary,
            commands::budget::get_budget_overview,
            commands::budget::set_budget,
            commands::budget::clear_budget,
            commands::budget::set_app_allocation,
            commands::budget::delete_app_allocation,
            commands::budget::ack_alert,
            commands::policy::get_policy_state,
            commands::policy::set_policy_config,
            commands::policy::add_domain_rule,
            commands::policy::delete_domain_rule,
            commands::policy::get_foreground_app,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Ephemeter");
}
