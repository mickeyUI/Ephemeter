//! ephemeter-svc: the elevated half of Ephemeter.
//!
//! Runs as a Windows service (LocalSystem, auto-start, depends on BFE) and owns
//! every privileged operation: WFP filters, the rule database, resetting
//! existing connections. The UI never runs elevated; it talks to this service
//! over a local named pipe. Because the persistent WFP filters live in the
//! Base Filtering Engine, blocks stay in force even if this service or the UI
//! is stopped or crashes - and `ephemeter-svc recover` removes them again.

#[cfg(not(windows))]
fn main() {
    eprintln!("ephemeter-svc only runs on Windows.");
    std::process::exit(1);
}

#[cfg(windows)]
mod app {
    use ephemeter_core::ipc::{self, SERVICE_NAME};
    use ephemeter_core::logging;
    use ephemeter_core::services::enforcement_service::Enforcement;
    use ephemeter_core::windows::elevation::is_elevated;
    use ephemeter_core::{nc_error, nc_info, nc_warn};
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceDependency,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const USAGE: &str = "ephemeter-svc - Ephemeter enforcement service

USAGE (run from an elevated prompt):
  ephemeter-svc install [--allow-unsafe-path]   install + start the Windows service
  ephemeter-svc uninstall [--keep-rules]        stop + remove the service (removes all rules unless --keep-rules)
  ephemeter-svc recover                         EMERGENCY: remove every Ephemeter filter and rule
  ephemeter-svc status                          show service/WFP state
  ephemeter-svc run                             run in the foreground (debugging)
";

    fn data_paths() -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = logging::program_data_dir();
        (dir.join("ephemeter.db"), dir.join("logs").join("service.log"))
    }

    /// Initialize the service file logger and install the panic hook.
    fn init_logging() -> std::path::PathBuf {
        let dir = logging::program_data_dir().join("logs");
        let path = logging::init("service", &dir, "service.log");
        logging::install_panic_hook();
        path
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let cmd = args.first().map(|s| s.as_str()).unwrap_or("service");
        let code = match cmd {
            "service" => run_as_service(),
            "run" => run_foreground(),
            "install" => admin_only(|| install(args.iter().any(|a| a == "--allow-unsafe-path"))),
            "uninstall" => admin_only(|| uninstall(args.iter().any(|a| a == "--keep-rules"))),
            "recover" => admin_only(recover),
            "status" => status(),
            _ => {
                eprintln!("{USAGE}");
                2
            }
        };
        std::process::exit(code);
    }

    fn admin_only(f: impl FnOnce() -> i32) -> i32 {
        if !is_elevated() {
            eprintln!("ERROR: this command needs administrator rights. Re-run from an elevated (Run as administrator) prompt.");
            return 2;
        }
        f()
    }

    // ---------------------------------------------------------------- service host

    define_windows_service!(ffi_service_main, service_main);

    fn run_as_service() -> i32 {
        init_logging();
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => 0,
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1063) => {
                eprintln!("This executable is a Windows service and was not started by the Service Control Manager.\n\n{USAGE}");
                2
            }
            Err(e) => {
                nc_error!("service dispatcher failed: {e}");
                1
            }
        }
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = service_body() {
            nc_error!("service terminated with error: {e}");
        }
    }

    fn report(handle: &service_control_handler::ServiceStatusHandle, state: ServiceState, accept: ServiceControlAccept) {
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    }

    fn service_body() -> windows_service::Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_h = stop.clone();
        let handle = service_control_handler::register(SERVICE_NAME, move |ctl| match ctl {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_h.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        report(&handle, ServiceState::StartPending, ServiceControlAccept::empty());
        nc_info!("Ephemeter service starting (v{})", env!("CARGO_PKG_VERSION"));
        report(&handle, ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);

        worker(stop.clone());

        nc_info!("Ephemeter service stopping (WFP filters stay in place by design; use `recover` to remove)");
        report(&handle, ServiceState::Stopped, ServiceControlAccept::empty());
        Ok(())
    }

    /// Shared by service mode and foreground mode.
    fn worker(stop: Arc<AtomicBool>) {
        let (db, log) = data_paths();
        let enf = match Enforcement::new(&db, &log) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                nc_error!("fatal: {e}");
                return;
            }
        };
        // Re-create persistent policy from the database (boot / restart path).
        enf.reconcile();
        // Start ETW network traffic accounting inside the elevated service.
        enf.start_traffic_monitor();

        let server_stop = stop.clone();
        let handler_enf = enf.clone();
        let server = std::thread::spawn(move || {
            let handler: Arc<ipc::server::Handler> = Arc::new(move |req| handler_enf.handle(req));
            if let Err(e) = ipc::server::serve(handler, server_stop) {
                nc_error!("IPC server stopped: {e}");
            }
        });

        let mut last_tick = std::time::Instant::now();
        let mut last_flush = std::time::Instant::now();
        let mut last_budget = std::time::Instant::now();
        let mut last_domain_sync = std::time::Instant::now();
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(300));
            if last_tick.elapsed() >= Duration::from_secs(2) {
                enf.rollback_expired();
                last_tick = std::time::Instant::now();
            }
            if last_flush.elapsed() >= Duration::from_secs(10) {
                enf.flush_traffic();
                last_flush = std::time::Instant::now();
            }
            if last_budget.elapsed() >= Duration::from_secs(30) {
                enf.enforce_budgets();
                last_budget = std::time::Instant::now();
            }
            if last_domain_sync.elapsed() >= Duration::from_secs(300) {
                enf.sync_domain_blocks();
                last_domain_sync = std::time::Instant::now();
            }
            if server.is_finished() {
                break;
            }
        }
        stop.store(true, Ordering::SeqCst);
        enf.stop_traffic_monitor();
        // wake the blocking ConnectNamedPipe so the server thread can exit
        let _ = std::fs::OpenOptions::new().read(true).write(true).open(ipc::PIPE_NAME);
        let _ = server.join();
    }

    fn run_foreground() -> i32 {
        let log = init_logging();
        if !is_elevated() {
            eprintln!("ERROR: WFP needs administrator rights. Run this from an elevated prompt.");
            return 2;
        }
        println!("Running in foreground. Log: {}  (Ctrl+C to stop)", log.display());
        worker(Arc::new(AtomicBool::new(false)));
        0
    }

    // ---------------------------------------------------------------- CLI commands

    fn is_user_writable_location(exe: &std::path::Path) -> bool {
        let p = ephemeter_core::policy::normalize(&exe.to_string_lossy());
        let safe_roots: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .map(|v| ephemeter_core::policy::normalize(&v))
            .collect();
        !safe_roots.iter().any(|r| p.starts_with(&format!("{r}\\")))
    }

    fn install(allow_unsafe: bool) -> i32 {
        init_logging();
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => {
                eprintln!("cannot determine executable path: {e}");
                return 1;
            }
        };
        if is_user_writable_location(&exe) {
            if !allow_unsafe {
                eprintln!(
                    "REFUSING TO INSTALL: {} is outside Program Files.\nThe service runs as LocalSystem; if a normal user can modify this file they could replace it and gain SYSTEM rights.\nCopy ephemeter-svc.exe (and ephemeter.exe) to e.g. C:\\Program Files\\Ephemeter\\ and install from there.\nFor development only you can pass --allow-unsafe-path.",
                    exe.display()
                );
                return 2;
            }
            eprintln!("WARNING: installing from a user-writable path ({}). Development use only!", exe.display());
            nc_warn!("service installed from unsafe path {}", exe.display());
        }
        let result = (|| -> windows_service::Result<()> {
            let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
            let info = ServiceInfo {
                name: OsString::from(SERVICE_NAME),
                display_name: OsString::from("Ephemeter Enforcement Service"),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe.clone(),
                launch_arguments: vec![OsString::from("service")],
                dependencies: vec![ServiceDependency::Service(OsString::from("BFE"))],
                account_name: None, // LocalSystem
                account_password: None,
            };
            let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
            let service = match manager.open_service(SERVICE_NAME, access) {
                Ok(s) => {
                    s.change_config(&info)?;
                    s
                }
                Err(_) => manager.create_service(&info, access)?,
            };
            service.set_description("Applies and maintains Ephemeter per-application network block rules (Windows Filtering Platform).")?;
            service.update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
                reboot_msg: None,
                command: None,
                actions: Some(vec![
                    ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
                    3
                ]),
            })?;
            // Restart the service if an older instance is already running so the newly
            // built binary is actually loaded instead of keeping the old IPC server alive.
            if service.query_status()?.current_state == ServiceState::Running {
                let _ = service.stop();
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(200));
                    if service.query_status()?.current_state == ServiceState::Stopped {
                        break;
                    }
                }
            }
            let st = service.query_status()?.current_state;
            if st == ServiceState::StopPending {
                eprintln!("ERROR: existing EphemeterSvc did not stop in time (still StopPending). Run `taskkill /F /IM ephemeter-svc.exe` from an admin prompt and retry.");
                nc_warn!("install: existing service remained StopPending after timeout");
            } else if st != ServiceState::Running {
                service.start::<OsString>(&[])?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                nc_info!("service installed and started from {}", exe.display());
                println!("Ephemeter service installed and started ({}).", exe.display());
                0
            }
            Err(e) => {
                nc_error!("install failed: {e}");
                eprintln!("Install failed: {e}");
                1
            }
        }
    }

    fn uninstall(keep_rules: bool) -> i32 {
        init_logging();
        if !keep_rules {
            println!("Removing all Ephemeter rules first (use --keep-rules to skip)...");
            if recover() != 0 {
                eprintln!("Rule removal failed; aborting uninstall so rules stay manageable.");
                return 1;
            }
        } else {
            println!("NOTE: persistent block filters stay active without the service. Run `recover` to remove them later.");
        }
        let result = (|| -> windows_service::Result<()> {
            let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
            let service = manager.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)?;
            if service.query_status()?.current_state != ServiceState::Stopped {
                let _ = service.stop();
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(200));
                    if service.query_status()?.current_state == ServiceState::Stopped {
                        break;
                    }
                }
            }
            service.delete()
        })();
        match result {
            Ok(()) => {
                nc_info!("service uninstalled");
                println!("Service removed.");
                0
            }
            Err(e) => {
                eprintln!("Uninstall failed: {e}");
                1
            }
        }
    }

    fn recover() -> i32 {
        init_logging();
        let (db, log) = data_paths();
        let enf = match Enforcement::new(&db, &log) {
            Ok(e) => e,
            Err(e) => {
                // Even if the DB is unreadable we can still wipe WFP objects.
                eprintln!("Warning: {e}\nFalling back to removing WFP objects only.");
                return match ephemeter_core::windows::wfp::Engine::open().and_then(|e| e.remove_everything()) {
                    Ok(n) => {
                        println!("Removed {n} Ephemeter filter(s). The rule database was not touched.");
                        0
                    }
                    Err(e) => {
                        eprintln!("Recovery failed: {e}");
                        1
                    }
                };
            }
        };
        match enf.recover_all() {
            Ok(n) => {
                println!("Recovery complete: removed {n} Ephemeter filter(s) and all stored rules. Normal network access is restored.");
                0
            }
            Err(e) => {
                eprintln!("Recovery failed: {e}");
                1
            }
        }
    }

    fn status() -> i32 {
        let (db, log) = data_paths();
        println!("elevated: {}", is_elevated());
        match ipc::client::call(&ipc::Request::Status) {
            Ok(r) => println!("service: running\n{}", serde_json::to_string_pretty(&r.data).unwrap_or_default()),
            Err(e) => println!("service: {e}"),
        }
        println!("db: {}\nlog: {}", db.display(), log.display());
        0
    }
}

#[cfg(windows)]
fn main() {
    app::main();
}
