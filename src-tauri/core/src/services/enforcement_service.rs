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

use crate::budgets;
use crate::database::RuleDb;
use crate::ipc::{BlockResult, Request, Response, ServiceStatus};
use crate::logging::now_secs;
use crate::models::{
    AllocationStatus, BudgetOverview, BudgetPeriod, DomainAction, LimitAction, OperatingMode,
    PolicyConfig, PolicyState, Rule, TrafficSummary,
};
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

    /// Compute the full global budget, per-application allocations, rolling prediction, and alerts.
    pub fn budget_overview(&self) -> Result<BudgetOverview, String> {
        self.flush_traffic();
        let now = now_secs();
        let db = self.db();
        let budget = db.get_active_budget().map_err(|e| format!("database error: {e}"))?;
        let history_since = now - 7 * 86_400;
        let hourly_history = db.query_hourly_traffic(history_since).map_err(|e| format!("database error: {e}"))?;
        let alerts = db.list_active_alerts(25).map_err(|e| format!("database error: {e}"))?;

        let Some(budget) = budget else {
            let prediction = budgets::compute_prediction(None, &hourly_history, now);
            return Ok(BudgetOverview {
                prediction,
                alerts,
                ..Default::default()
            });
        };

        let period_start = budgets::period_start_for(now, budget.period);
        let (rx, tx) = db
            .query_total_traffic_since(period_start)
            .map_err(|e| format!("database error: {e}"))?;
        let consumed_total = rx.saturating_add(tx);
        let remaining_bytes = budget.limit_bytes.saturating_sub(consumed_total);
        let pct = budgets::usage_pct(consumed_total, budget.limit_bytes);
        let threshold_reached = pct >= budget.warn_threshold_pct as f64;
        let exceeded = consumed_total >= budget.limit_bytes && budget.limit_bytes > 0;
        let prediction = budgets::compute_prediction(Some(remaining_bytes), &hourly_history, now);

        let raw_allocs = db.list_allocations(budget.id).map_err(|e| format!("database error: {e}"))?;
        let mut allocations = Vec::with_capacity(raw_allocs.len());
        for a in raw_allocs {
            let (arx, atx) = db
                .query_app_traffic_since(&a.app_key, period_start)
                .map_err(|e| format!("database error: {e}"))?;
            let atotal = arx.saturating_add(atx);
            let arem = a.limit_bytes.saturating_sub(atotal);
            let apct = budgets::usage_pct(atotal, a.limit_bytes);
            allocations.push(AllocationStatus {
                allocation: a.clone(),
                consumed_rx: arx,
                consumed_tx: atx,
                consumed_total: atotal,
                remaining_bytes: arem,
                usage_pct: apct,
                threshold_reached: apct >= a.warn_threshold_pct as f64,
                exceeded: atotal >= a.limit_bytes && a.limit_bytes > 0,
            });
        }

        Ok(BudgetOverview {
            budget: Some(budget),
            consumed_rx: rx,
            consumed_tx: tx,
            consumed_total,
            remaining_bytes,
            usage_pct: pct,
            threshold_reached,
            exceeded,
            prediction,
            allocations,
            alerts,
        })
    }

    /// Create or update the active global data budget and return the updated overview.
    pub fn set_budget(
        &self,
        period: BudgetPeriod,
        limit_bytes: u64,
        warn_threshold_pct: u8,
        limit_action: LimitAction,
    ) -> Result<BudgetOverview, String> {
        if limit_bytes == 0 {
            return Err("Budget limit must be greater than zero.".into());
        }
        let now = now_secs();
        let period_start = budgets::period_start_for(now, period);
        self.db()
            .upsert_active_budget(period, limit_bytes, warn_threshold_pct, limit_action, period_start, now)
            .map_err(|e| format!("database error: {e}"))?;
        nc_info!("budget updated: period={} limit={}B warn={}% action={}", period.as_str(), limit_bytes, warn_threshold_pct, limit_action.as_str());
        self.budget_overview()
    }

    /// Disable the active global data budget and return the updated overview.
    pub fn clear_budget(&self) -> Result<BudgetOverview, String> {
        self.db().clear_active_budget().map_err(|e| format!("database error: {e}"))?;
        nc_info!("global budget cleared");
        self.budget_overview()
    }

    /// Add or update a per-application allocation under the active global budget.
    pub fn set_app_allocation(
        &self,
        app_key: &str,
        limit_bytes: u64,
        warn_threshold_pct: u8,
        limit_action: LimitAction,
    ) -> Result<BudgetOverview, String> {
        if limit_bytes == 0 {
            return Err("Allocation limit must be greater than zero.".into());
        }
        let now = now_secs();
        let budget = self
            .db()
            .get_active_budget()
            .map_err(|e| format!("database error: {e}"))?
            .ok_or_else(|| "Set a global data budget before adding per-application allocations.".to_string())?;
        self.db()
            .upsert_allocation(budget.id, app_key, limit_bytes, warn_threshold_pct, limit_action, now)
            .map_err(|e| format!("database error: {e}"))?;
        nc_info!("allocation updated for {app_key}: limit={limit_bytes}B action={}", limit_action.as_str());
        self.budget_overview()
    }

    /// Remove a per-application allocation under the active global budget.
    pub fn delete_app_allocation(&self, app_key: &str) -> Result<BudgetOverview, String> {
        let budget = self
            .db()
            .get_active_budget()
            .map_err(|e| format!("database error: {e}"))?;
        if let Some(b) = budget {
            self.db()
                .delete_allocation(b.id, app_key)
                .map_err(|e| format!("database error: {e}"))?;
        }
        self.budget_overview()
    }

    /// Mark an alert as acknowledged and return the updated budget overview.
    pub fn ack_alert(&self, id: i64) -> Result<BudgetOverview, String> {
        self.db()
            .acknowledge_alert(id, now_secs())
            .map_err(|e| format!("database error: {e}"))?;
        self.budget_overview()
    }

    /// Return the current persisted policy configuration, domain rules, and honest capability notes.
    pub fn policy_state(&self) -> Result<PolicyState, String> {
        let db = self.db();
        let config = db.load_policy_config().map_err(|e| format!("database error: {e}"))?;
        let domain_rules = db.list_domain_rules().map_err(|e| format!("database error: {e}"))?;
        Ok(PolicyState {
            config,
            domain_rules,
            domain_note: "Global domain blocks resolve via DNS and install WFP IP block filters (refreshed automatically). Per-app domain rules are evaluated by the policy engine; encrypted DNS (DoH), CDNs, and QUIC/ECH limit 100% visibility without a local proxy.".into(),
        })
    }

    /// Persist a new central policy configuration, apply WFP kill switch state, and return the updated policy state.
    pub fn set_policy_config(&self, config: PolicyConfig) -> Result<PolicyState, String> {
        let prev_kill = self.db().load_policy_config().map(|c| c.kill_switch).unwrap_or(false);
        if config.kill_switch != prev_kill {
            let engine = Engine::open()?;
            engine.set_kill_switch(config.kill_switch, &self.own_paths)?;
            nc_warn!("GLOBAL KILL SWITCH set to {}", config.kill_switch);
        }
        self.db()
            .save_policy_config(&config, now_secs())
            .map_err(|e| format!("database error: {e}"))?;
        nc_info!(
            "policy updated: mode={:?} kill_switch={} default_deny={} fg_enabled={} fg_monitor_only={}",
            config.mode,
            config.kill_switch,
            config.default_deny,
            config.foreground.enabled,
            config.foreground.monitoring_only
        );
        self.policy_state()
    }

    /// Resolve active global domain-block rules via DNS and synchronize WFP IP block filters.
    pub fn sync_domain_blocks(&self) {
        use std::net::ToSocketAddrs;
        let now = now_secs();
        let rules = match self.db().list_domain_rules() {
            Ok(r) => r,
            Err(e) => {
                nc_error!("sync_domain_blocks: cannot read rules: {e}");
                return;
            }
        };
        let mut entries = Vec::new();
        for r in rules {
            if r.action != DomainAction::Block || r.app_key.is_some() {
                continue;
            }
            if r.expires_at.map(|e| e <= now).unwrap_or(false) {
                continue;
            }
            let target = format!("{}:443", r.domain);
            let ips: Vec<std::net::IpAddr> = target
                .to_socket_addrs()
                .map(|iter| iter.map(|sa| sa.ip()).collect())
                .unwrap_or_default();
            if !ips.is_empty() {
                entries.push((r.domain, ips));
            }
        }
        if let Ok(engine) = Engine::open() {
            match engine.sync_domain_blocks(&entries) {
                Ok(n) if n > 0 || !entries.is_empty() => {
                    nc_info!("domain WFP sync: {n} IP filter(s) from {} active domain(s)", entries.len());
                }
                Ok(_) => {}
                Err(e) => nc_warn!("domain WFP sync failed: {e}"),
            }
        }
    }

    /// Add a global or per-application domain rule (with optional expiry duration in minutes).
    pub fn add_domain_rule(
        &self,
        app_key: Option<String>,
        domain: String,
        action: DomainAction,
        duration_mins: Option<u32>,
    ) -> Result<PolicyState, String> {
        let clean = crate::policies::normalize_domain(&domain);
        if clean.is_empty() || !clean.contains('.') {
            return Err("Enter a valid domain name (e.g. example.com).".into());
        }
        let now = now_secs();
        let expires_at = duration_mins
            .filter(|m| *m > 0)
            .map(|m| now + (m as i64) * 60);
        self.db()
            .add_domain_rule(app_key.as_deref(), &clean, action, expires_at, now)
            .map_err(|e| format!("database error: {e}"))?;
        nc_info!("domain rule added: {} {:?} (app={:?})", clean, action, app_key);
        self.sync_domain_blocks();
        self.policy_state()
    }

    /// Delete a domain rule by id and return the updated policy state.
    pub fn delete_domain_rule(&self, id: i64) -> Result<PolicyState, String> {
        self.db()
            .delete_domain_rule(id)
            .map_err(|e| format!("database error: {e}"))?;
        self.sync_domain_blocks();
        self.policy_state()
    }

    /// Evaluate active budget thresholds, Auto mode spike thresholds, and per-application
    /// allocations, recording alerts and blocking non-system applications whose allocations
    /// are exceeded with a block action.
    pub fn enforce_budgets(&self) {
        let now = now_secs();
        // Check Auto mode hourly traffic spike threshold.
        // Bind `cfg` and `total_res` before branching so the `MutexGuard<RuleDb>` temporary
        // is dropped at the semicolon (avoids a Rust 2021 `if let` self-deadlock).
        let cfg_res = self.db().load_policy_config();
        if let Ok(cfg) = cfg_res {
            if cfg.mode == OperatingMode::Auto && cfg.auto_alert_mb_per_hour > 0 {
                let threshold_bytes = cfg.auto_alert_mb_per_hour.saturating_mul(1024 * 1024);
                let hour_start = now - 3600;
                let total_res = self.db().query_total_traffic_since(hour_start);
                if let Ok((rx, tx)) = total_res {
                    let total = rx.saturating_add(tx);
                    if total >= threshold_bytes {
                        let _ = self.db().record_alert_once(
                            "auto_mode_spike",
                            "warning",
                            None,
                            &format!(
                                "Auto mode alert: total usage in the last hour ({:.1} MB) exceeded your {} MB/h threshold.",
                                total as f64 / (1024.0 * 1024.0),
                                cfg.auto_alert_mb_per_hour
                            ),
                            hour_start,
                            now,
                        );
                    }
                }
            }
        }
        let overview = match self.budget_overview() {
            Ok(o) => o,
            Err(e) => {
                nc_error!("budget check failed: {e}");
                return;
            }
        };
        let Some(budget) = overview.budget else {
            return;
        };
        let period_start = budgets::period_start_for(now, budget.period);

        if overview.exceeded {
            let extra = if budget.limit_action == LimitAction::Throttle {
                " (throttling is not available without a kernel driver; notify-only fallback active)"
            } else {
                ""
            };
            let _ = self.db().record_alert_once(
                "global_budget_exceeded",
                "critical",
                None,
                &format!("Global {} data budget exceeded ({:.1}%).{extra}", budget.period.as_str(), overview.usage_pct),
                period_start,
                now,
            );
        } else if overview.threshold_reached {
            let _ = self.db().record_alert_once(
                "global_budget_warn",
                "warning",
                None,
                &format!("Global {} data budget reached {:.1}%.", budget.period.as_str(), overview.usage_pct),
                period_start,
                now,
            );
        }

        for a in overview.allocations {
            let key = &a.allocation.app_key;
            if a.exceeded {
                let inserted = self.db().record_alert_once(
                    "app_alloc_exceeded",
                    "critical",
                    Some(key),
                    &format!("Data allocation exceeded for {key} ({:.1}%).", a.usage_pct),
                    period_start,
                    now,
                ).unwrap_or(false);
                if inserted && matches!(a.allocation.limit_action, LimitAction::Block | LimitAction::BlockPeriod) {
                    if let Err(e) = self.block(key, None, vec![], 0) {
                        nc_warn!("could not auto-block {key} after exceeding allocation: {e}");
                    }
                }
            } else if a.threshold_reached {
                let _ = self.db().record_alert_once(
                    "app_alloc_warn",
                    "warning",
                    Some(key),
                    &format!("Data allocation reached {:.1}% for {key}.", a.usage_pct),
                    period_start,
                    now,
                );
            }
        }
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
            Request::BudgetOverview => self.budget_overview().map(Response::ok),
            Request::SetBudget { period, limit_bytes, warn_threshold_pct, limit_action } => {
                self.set_budget(period, limit_bytes, warn_threshold_pct, limit_action).map(Response::ok)
            }
            Request::ClearBudget => self.clear_budget().map(Response::ok),
            Request::SetAppAllocation { app_key, limit_bytes, warn_threshold_pct, limit_action } => {
                self.set_app_allocation(&app_key, limit_bytes, warn_threshold_pct, limit_action).map(Response::ok)
            }
            Request::DeleteAppAllocation { app_key } => self.delete_app_allocation(&app_key).map(Response::ok),
            Request::AckAlert { id } => self.ack_alert(id).map(Response::ok),
            Request::PolicyState => self.policy_state().map(Response::ok),
            Request::SetPolicyConfig { config } => self.set_policy_config(config).map(Response::ok),
            Request::AddDomainRule { app_key, domain, action, duration_mins } => {
                self.add_domain_rule(app_key, domain, action, duration_mins).map(Response::ok)
            }
            Request::DeleteDomainRule { id } => self.delete_domain_rule(id).map(Response::ok),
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
        // Re-apply persisted kill switch and active global domain IP blocks.
        let cfg_res = self.db().load_policy_config();
        if let Ok(cfg) = cfg_res {
            if let Err(e) = engine.set_kill_switch(cfg.kill_switch, &self.own_paths) {
                nc_error!("reconcile: could not sync kill switch: {e}");
            }
        }
        self.sync_domain_blocks();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_budgets_auto_mode_does_not_deadlock() {
        let dir = std::env::temp_dir().join(format!("ephemeter-enf-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("test.db");
        let log_path = dir.join("test.log");
        let enf = Enforcement::new(&db_path, &log_path).unwrap();

        let mut cfg = PolicyConfig::default();
        cfg.mode = OperatingMode::Auto;
        cfg.auto_alert_mb_per_hour = 10;
        enf.db().save_policy_config(&cfg, now_secs()).unwrap();

        let now = now_secs();
        enf.db()
            .add_traffic_deltas(&[("c:\\apps\\browser.exe".into(), now - 60, 60, 20 * 1024 * 1024, 0)])
            .unwrap();

        // Must complete without self-deadlocking on `self.db()` and emit the spike alert.
        enf.enforce_budgets();
        let alerts = enf.db().list_active_alerts(10).unwrap();
        assert!(alerts.iter().any(|a| a.kind == "auto_mode_spike"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
