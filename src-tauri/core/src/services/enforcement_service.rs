//! Enforcement orchestration, run inside the elevated service (and by the
//! `ephemeter-svc recover` CLI). Order of operations is chosen so that every
//! failure leaves the machine in the *less restrictive* state:
//!
//!  block:   validate -> WFP transaction (atomic) -> DB write (on failure: undo WFP)
//!           -> reset existing TCP connections -> verify
//!  unblock: WFP transaction removes filters first -> then DB row deleted
//!  startup: DB is the source of truth; orphan filters are removed, missing
//!           ones re-created individually (one bad path can't block the rest)
//!  tick:    rules still on probation after their deadline are rolled back

use crate::database::RuleDb;
use crate::ipc::{BlockResult, Request, Response, ServiceStatus};
use crate::logging::now_secs;
use crate::models::{Rule, TrafficSummary};
use crate::policy::{self, normalize};
use crate::windows::traffic::{self, TrafficCollector};
use crate::windows::wfp::{self, Engine};
use crate::windows::{elevation, networking};
use crate::{nc_error, nc_info, nc_warn};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const MAX_CHILD_RULES: usize = 32;
pub const MAX_CONFIRM_SECS: u32 = 600;

pub struct Enforcement {
    db: Mutex<RuleDb>,
    db_path: PathBuf,
    log_path: PathBuf,
    own_paths: Vec<String>,
    traffic: Mutex<Option<TrafficCollector>>,
}

fn own_paths() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        v.push(exe.to_string_lossy().to_string());
        if let Some(dir) = exe.parent() {
            for n in ["ephemeter.exe", "ephemeter-svc.exe"] {
                v.push(dir.join(n).to_string_lossy().to_string());
            }
        }
    }
    v
}

impl Enforcement {
    /// Open the rule/accounting database and initialize enforcement state.
    pub fn new(db_path: &Path, log_path: &Path) -> Result<Self, String> {
        let db = RuleDb::open(db_path).map_err(|e| format!("cannot open rule database {}: {e}", db_path.display()))?;
        Ok(Self {
            db: Mutex::new(db),
            db_path: db_path.into(),
            log_path: log_path.into(),
            own_paths: own_paths(),
            traffic: Mutex::new(None),
        })
    }

    /// Start the ETW network traffic collector inside the elevated service.
    pub fn start_traffic_monitor(&self) {
        let mut slot = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return;
        }
        *slot = Some(TrafficCollector::start());
    }

    /// Flush buffered ETW traffic deltas into SQLite `traffic_usage`.
    pub fn flush_traffic(&self) {
        let deltas = {
            let slot = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
            match slot.as_ref() {
                Some(t) => t.drain_deltas(),
                None => return,
            }
        };
        if deltas.is_empty() {
            return;
        }
        if let Err(e) = self.db().add_traffic_deltas(&deltas) {
            nc_error!("failed to persist traffic usage: {e}");
        }
    }

    /// Flush remaining deltas and stop the ETW traffic collector cleanly.
    pub fn stop_traffic_monitor(&self) {
        self.flush_traffic();
        let mut slot = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut collector) = slot.take() {
            collector.stop();
        }
    }

    /// Flush live traffic deltas and return aggregated usage for the last `days` days plus today (UTC).
    pub fn traffic_summary(&self, days: u32) -> Result<TrafficSummary, String> {
        self.flush_traffic();
        let (active, error) = {
            let slot = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
            match slot.as_ref() {
                Some(t) => t.status(),
                None => (false, Some("Traffic monitor is not running in this service instance.".into())),
            }
        };
        let now = now_secs();
        let today_start = now - (now % 86_400);
        let span_days = days.clamp(1, 365) as i64;
        let since = today_start - (span_days - 1) * 86_400;

        let db = self.db();
        let apps = db.query_app_traffic(since, today_start).map_err(|e| format!("database error: {e}"))?;
        let hourly_today = db.query_hourly_traffic(today_start).map_err(|e| format!("database error: {e}"))?;
        let total_rx_today = apps.iter().map(|a| a.rx_today).sum();
        let total_tx_today = apps.iter().map(|a| a.tx_today).sum();
        Ok(TrafficSummary {
            active,
            error,
            method: traffic::METHOD_LABEL.into(),
            total_rx_today,
            total_tx_today,
            apps,
            hourly_today,
        })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, RuleDb> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn handle(&self, req: Request) -> Response {
        let r = match req {
            Request::Ping => Ok(Response::ok("pong")),
            Request::Status => Ok(Response::ok(self.status())),
            Request::ListRules => self.list_rules().map(Response::ok),
            Request::Block { path, display_name, child_paths, confirm_secs } => {
                self.block(&path, display_name, child_paths, confirm_secs).map(Response::ok)
            }
            Request::Unblock { path } => self.unblock(&path).map(Response::ok),
            Request::Confirm { path } => self.confirm(&path).map(Response::ok),
            Request::RecoverAll => self.recover_all().map(Response::ok),
            Request::ReadLog { max_lines } => Ok(Response::ok(crate::logging::tail(&self.log_path, max_lines.min(5000)))),
            Request::TrafficSummary { days } => self.traffic_summary(days).map(Response::ok),
        };
        r.unwrap_or_else(|e| {
            nc_error!("request failed: {e}");
            Response::err(e)
        })
    }

    pub fn status(&self) -> ServiceStatus {
        let (wfp_ready, engine_error, filter_count) = match Engine::open().and_then(|e| e.list_filters()) {
            Ok(f) => (true, None, f.len()),
            Err(e) => (false, Some(e), 0),
        };
        ServiceStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            elevated: elevation::is_elevated(),
            wfp_ready,
            engine_error,
            rule_count: self.db().list().map(|r| r.len()).unwrap_or(0),
            filter_count,
            db_path: self.db_path.to_string_lossy().into(),
            log_path: self.log_path.to_string_lossy().into(),
        }
    }

    pub fn list_rules(&self) -> Result<Vec<Rule>, String> {
        let mut rules = self.db().list().map_err(|e| format!("database error: {e}"))?;
        // Ground truth for "is it blocked right now" is the WFP engine.
        let counts = Engine::open().and_then(|e| e.list_filters()).map(|f| wfp::count_by_path(&f));
        for r in rules.iter_mut() {
            match &counts {
                Ok(c) => {
                    r.filter_count = c.get(&normalize(&r.path)).copied().unwrap_or(0);
                    r.enforced = r.filter_count >= wfp::FILTERS_PER_APP;
                }
                Err(_) => {
                    r.filter_count = 0;
                    r.enforced = false;
                }
            }
        }
        Ok(rules)
    }

    pub fn block(&self, path: &str, display_name: Option<String>, child_paths: Vec<String>, confirm_secs: u32) -> Result<BlockResult, String> {
        let mut warnings = Vec::new();
        policy::check_blockable(path, &self.own_paths)?;
        if !Path::new(path).is_file() {
            return Err(format!("'{path}' does not exist or is not a file."));
        }
        let existing: HashSet<String> = self.db().list().map_err(|e| e.to_string())?.iter().map(|r| normalize(&r.path)).collect();

        let mut all: Vec<String> = vec![path.to_string()];
        let mut seen: HashSet<String> = HashSet::from([normalize(path)]);
        for c in child_paths {
            let n = normalize(&c);
            if seen.contains(&n) || (existing.contains(&n)) {
                continue;
            }
            if all.len() > MAX_CHILD_RULES {
                warnings.push(format!("Too many child executables; '{c}' and later ones were not blocked."));
                break;
            }
            match policy::check_blockable(&c, &self.own_paths) {
                Ok(()) if Path::new(&c).is_file() => {
                    seen.insert(n);
                    all.push(c);
                }
                Ok(()) => warnings.push(format!("Child '{c}' skipped: file not found.")),
                Err(why) => warnings.push(format!("Child '{c}' skipped: {why}")),
            }
        }

        let confirm_secs = confirm_secs.min(MAX_CONFIRM_SECS);
        nc_info!("BLOCK requested: {} (+{} child executables), probation {}s", path, all.len() - 1, confirm_secs);

        // 1) atomic WFP change - on error nothing was committed
        let engine = Engine::open()?;
        engine.block_apps(&all).map_err(|e| {
            nc_error!("BLOCK failed for {path}: {e} (transaction rolled back)");
            format!("Could not apply the block rule: {e}. No changes were made.")
        })?;
        nc_info!("WFP filters committed for {} executable(s)", all.len());

        // 2) persist intent; if that fails, undo so we never hold an untracked rule
        let now = now_secs();
        let pending = if confirm_secs > 0 { Some(now + confirm_secs as i64) } else { None };
        let main_name = display_name.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| file_stem(path));
        let mut rules = Vec::new();
        let db_result: Result<(), String> = (|| {
            let db = self.db();
            for (i, p) in all.iter().enumerate() {
                let rule = Rule {
                    path: p.clone(),
                    display_name: if i == 0 { main_name.clone() } else { format!("{} (child of {})", file_stem(p), main_name) },
                    created_at: now,
                    parent_path: if i == 0 { None } else { Some(path.to_string()) },
                    pending_until: pending,
                    enforced: true,
                    filter_count: wfp::FILTERS_PER_APP,
                };
                db.insert(&rule).map_err(|e| format!("database error: {e}"))?;
                rules.push(rule);
            }
            Ok(())
        })();
        if let Err(e) = db_result {
            nc_error!("DB write failed after WFP commit, undoing filters: {e}");
            let _ = engine.unblock_apps(&all);
            return Err(format!("Rule could not be saved ({e}); the block was undone."));
        }

        // 3) deal with connections that already exist
        let kill = networking::terminate_tcp_for_paths(&all).unwrap_or_else(|e| {
            warnings.push(format!("Could not reset existing connections: {e}"));
            Default::default()
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        let (remaining_v4, remaining_v6) = networking::count_established(&all).unwrap_or((0, 0));
        nc_info!(
            "BLOCK applied: {} - reset {} TCP connection(s), {} failed, remaining established v4={} v6={}",
            path, kill.terminated, kill.failed, remaining_v4, remaining_v6
        );
        if remaining_v6 > 0 {
            warnings.push("IPv6 connections cannot be reset by Windows APIs; they are cut by WFP re-authorization and may take a moment.".into());
        }
        if pending.is_some() {
            warnings.push(format!("Rule is on probation: it will be removed automatically in {confirm_secs}s unless confirmed."));
        }
        Ok(BlockResult {
            rules,
            terminated_connections: kill.terminated,
            failed_terminations: kill.failed,
            remaining_established: remaining_v4,
            remaining_ipv6: remaining_v6,
            warnings,
        })
    }

    pub fn unblock(&self, path: &str) -> Result<Vec<String>, String> {
        let rule = self.db().get(path).map_err(|e| e.to_string())?;
        let rule = rule.ok_or_else(|| "There is no Ephemeter rule for this application.".to_string())?;
        if let Some(parent) = &rule.parent_path {
            return Err(format!("This executable is blocked as a child of '{parent}'. Unblock the parent application instead."));
        }
        let mut paths = vec![rule.path.clone()];
        for r in self.db().list().map_err(|e| e.to_string())? {
            if r.parent_path.as_deref().map(normalize) == Some(normalize(&rule.path)) {
                paths.push(r.path);
            }
        }
        nc_info!("UNBLOCK requested: {} ({} executable(s))", rule.path, paths.len());
        // WFP first: the user regains access even if the DB write fails afterwards.
        let engine = Engine::open()?;
        let removed = engine.unblock_apps(&paths).map_err(|e| {
            nc_error!("UNBLOCK failed for {}: {e}", rule.path);
            format!("Could not remove the block rule: {e}")
        })?;
        let removed_rules = self.db().delete_tree(&rule.path).map_err(|e| {
            nc_error!("filters removed but DB delete failed for {}: {e}", rule.path);
            format!("Filters were removed, but the rule database could not be updated: {e}")
        })?;
        nc_info!("UNBLOCK done: removed {} filter(s), {} rule(s)", removed, removed_rules.len());
        Ok(removed_rules)
    }

    pub fn confirm(&self, path: &str) -> Result<(), String> {
        self.db().set_pending(path, None).map_err(|e| e.to_string())?;
        nc_info!("rule confirmed (probation cleared): {path}");
        Ok(())
    }

    /// Remove every Ephemeter WFP object and every stored rule.
    pub fn recover_all(&self) -> Result<u32, String> {
        nc_warn!("RECOVERY: removing all Ephemeter filters and rules");
        let engine = Engine::open()?;
        let removed = engine.remove_everything().map_err(|e| format!("recovery failed: {e}"))?;
        let cleared = self.db().clear_all().map_err(|e| format!("filters removed, but clearing the database failed: {e}"))?;
        nc_warn!("RECOVERY complete: {removed} filter(s) and {cleared} rule(s) removed");
        Ok(removed)
    }

    /// Make WFP match the database. Called at service start (e.g. after reboot).
    pub fn reconcile(&self) {
        nc_info!("reconcile: starting");
        self.rollback_expired();
        let rules = match self.db().list() {
            Ok(r) => r,
            Err(e) => {
                nc_error!("reconcile: cannot read rules ({e}); leaving WFP untouched");
                return;
            }
        };
        let engine = match Engine::open() {
            Ok(e) => e,
            Err(e) => {
                nc_error!("reconcile: {e}");
                return;
            }
        };
        let filters = match engine.list_filters() {
            Ok(f) => f,
            Err(e) => {
                nc_error!("reconcile: {e}");
                return;
            }
        };
        let counts = wfp::count_by_path(&filters);
        let wanted: HashSet<String> = rules.iter().map(|r| normalize(&r.path)).collect();

        // orphans: filters that no rule in the database wants -> fail open, remove
        let orphans: Vec<String> = counts.keys().filter(|k| !wanted.contains(*k)).cloned().collect();
        if !orphans.is_empty() {
            nc_warn!("reconcile: removing {} orphan filter group(s) without a rule: {:?}", orphans.len(), orphans);
            if let Err(e) = engine.unblock_apps(&orphans) {
                nc_error!("reconcile: could not remove orphans: {e}");
            }
        }
        for r in &rules {
            if counts.get(&normalize(&r.path)).copied().unwrap_or(0) >= wfp::FILTERS_PER_APP {
                continue;
            }
            match engine.block_app(&r.path) {
                Ok(()) => nc_info!("reconcile: re-applied rule for {}", r.path),
                Err(e) => nc_error!("reconcile: could not apply rule for {} ({e}); rule kept but NOT enforced", r.path),
            }
        }
        nc_info!("reconcile: done ({} rule(s))", rules.len());
    }

    /// Roll back rules whose probation deadline has passed without confirmation.
    pub fn rollback_expired(&self) {
        let now = now_secs();
        let expired: Vec<Rule> = match self.db().list() {
            Ok(r) => r.into_iter().filter(|r| r.parent_path.is_none() && r.pending_until.map(|t| t <= now).unwrap_or(false)).collect(),
            Err(_) => return,
        };
        for r in expired {
            nc_warn!("ROLLBACK: rule for {} was not confirmed in time - removing", r.path);
            if let Err(e) = self.unblock(&r.path) {
                nc_error!("rollback of {} failed: {e}", r.path);
            }
        }
    }
}

fn file_stem(path: &str) -> String {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.strip_suffix(".exe").or_else(|| name.strip_suffix(".EXE")).unwrap_or(name).to_string()
}
