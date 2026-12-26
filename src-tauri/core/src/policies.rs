//! Central policy evaluation engine for operating modes, kill switch,
//! default-deny, domain rules, and foreground-only rules.
//!
//! All four operating modes (`UltimateLockdown`, `Controlled`, `Auto`, `Custom`)
//! flow through `evaluate()` so there are never duplicate enforcement paths.

use crate::models::{DomainAction, DomainRule, OperatingMode, PolicyConfig};
use crate::policy::normalize;

/// Result of evaluating a candidate network access request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block { reason: &'static str },
}

/// Normalize a domain string for case-insensitive matching (lowercase, strip trailing dot).
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Return true if `target_domain` equals `rule_domain` or is a subdomain of it.
pub fn domain_matches(rule_domain: &str, target_domain: &str) -> bool {
    let r = normalize_domain(rule_domain);
    let t = normalize_domain(target_domain);
    if r.is_empty() || t.is_empty() {
        return false;
    }
    t == r || t.ends_with(&format!(".{r}"))
}

/// Evaluate whether an app (and optional domain) is allowed under the central policy config.
pub fn evaluate(
    config: &PolicyConfig,
    app_key: &str,
    explicitly_allowed: bool,
    explicitly_blocked: bool,
    domain: Option<&str>,
    domain_rules: &[DomainRule],
    is_foreground: bool,
    now: i64,
) -> Decision {
    // 1. Kill switch always wins.
    if config.kill_switch {
        return Decision::Block { reason: "global kill switch active" };
    }

    // 2. Explicit app block always wins over allow modes.
    if explicitly_blocked {
        return Decision::Block { reason: "application is explicitly blocked" };
    }

    let norm_app = normalize(app_key);

    // 3. Domain rules (active & non-expired). App-specific rules take priority over global rules.
    if let Some(target) = domain {
        let active: Vec<&DomainRule> = domain_rules
            .iter()
            .filter(|r| r.expires_at.map(|e| e > now).unwrap_or(true))
            .filter(|r| {
                r.app_key
                    .as_deref()
                    .map(|k| normalize(k) == norm_app)
                    .unwrap_or(true)
            })
            .filter(|r| domain_matches(&r.domain, target))
            .collect();

        if let Some(app_rule) = active.iter().find(|r| r.app_key.is_some()) {
            return match app_rule.action {
                DomainAction::Allow => Decision::Allow,
                DomainAction::Block => Decision::Block { reason: "domain blocked for application" },
            };
        }
        if let Some(global_rule) = active.first() {
            if global_rule.action == DomainAction::Block {
                return Decision::Block { reason: "domain blocked globally" };
            }
        }
    }

    // 4. Foreground-only suspension (ignored when monitoring_only is true or app is exempt).
    if config.foreground.enabled && !config.foreground.monitoring_only && !is_foreground {
        let exempt = config
            .foreground
            .exempt_apps
            .iter()
            .any(|e| normalize(e) == norm_app);
        if !exempt {
            return Decision::Block { reason: "application is not in the foreground" };
        }
    }

    // 5. Operating mode / default-deny evaluation.
    match config.mode {
        OperatingMode::UltimateLockdown => {
            if explicitly_allowed {
                Decision::Allow
            } else {
                Decision::Block { reason: "ultimate lockdown: not explicitly allowed" }
            }
        }
        OperatingMode::Controlled | OperatingMode::Auto | OperatingMode::Custom => {
            if config.default_deny && !explicitly_allowed {
                Decision::Block { reason: "default-deny policy" }
            } else {
                Decision::Allow
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ForegroundPolicy;

    fn rule(id: i64, app: Option<&str>, domain: &str, action: DomainAction, expires_at: Option<i64>) -> DomainRule {
        DomainRule {
            id,
            app_key: app.map(|s| s.into()),
            domain: domain.into(),
            action,
            expires_at,
            created_at: 100,
        }
    }

    #[test]
    fn domain_matching_handles_subdomains_and_case() {
        assert!(domain_matches("Example.com", "api.example.com."));
        assert!(domain_matches("example.com", "example.com"));
        assert!(!domain_matches("example.com", "badexample.com"));
    }

    #[test]
    fn kill_switch_and_lockdown_block_correctly() {
        let mut cfg = PolicyConfig::default();
        cfg.kill_switch = true;
        assert!(matches!(
            evaluate(&cfg, "C:\\a.exe", true, false, None, &[], true, 1000),
            Decision::Block { reason: "global kill switch active" }
        ));

        cfg.kill_switch = false;
        cfg.mode = OperatingMode::UltimateLockdown;
        assert!(matches!(
            evaluate(&cfg, "C:\\a.exe", false, false, None, &[], true, 1000),
            Decision::Block { .. }
        ));
        assert_eq!(
            evaluate(&cfg, "C:\\a.exe", true, false, None, &[], true, 1000),
            Decision::Allow
        );
    }

    #[test]
    fn app_domain_rule_overrides_global_and_ignores_expired() {
        let cfg = PolicyConfig::default();
        let rules = vec![
            rule(1, None, "example.com", DomainAction::Block, None),
            rule(2, Some("C:\\browser.exe"), "api.example.com", DomainAction::Allow, Some(2000)),
        ];
        // Active app override allows api.example.com for browser.exe
        assert_eq!(
            evaluate(&cfg, "C:\\browser.exe", true, false, Some("api.example.com"), &rules, true, 1500),
            Decision::Allow
        );
        // After expiry, falls back to global block
        assert!(matches!(
            evaluate(&cfg, "C:\\browser.exe", true, false, Some("api.example.com"), &rules, true, 2500),
            Decision::Block { reason: "domain blocked globally" }
        ));
    }

    #[test]
    fn foreground_policy_respects_monitoring_only_and_exemptions() {
        let cfg = PolicyConfig {
            foreground: ForegroundPolicy {
                enabled: true,
                monitoring_only: true,
                grace_secs: 10,
                exempt_apps: vec!["C:\\music.exe".into()],
            },
            ..Default::default()
        };
        assert_eq!(
            evaluate(&cfg, "C:\\bg.exe", true, false, None, &[], false, 1000),
            Decision::Allow
        );

        let mut enforce = cfg.clone();
        enforce.foreground.monitoring_only = false;
        assert!(matches!(
            evaluate(&enforce, "C:\\bg.exe", true, false, None, &[], false, 1000),
            Decision::Block { reason: "application is not in the foreground" }
        ));
        assert_eq!(
            evaluate(&enforce, "C:\\music.exe", true, false, None, &[], false, 1000),
            Decision::Allow
        );
    }
}
