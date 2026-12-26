//! SQLite store for Ephemeter's persistent policy, accounting, and rule intent.
//! Actual enforcement state lives in WFP; the service reconciles rules with WFP
//! at startup. Schema changes are applied through versioned, transactional
//! migrations so existing databases upgrade safely without data loss.

use crate::models::{AppTraffic, Rule, TrafficBucket};
use crate::policy::normalize;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current latest schema version applied by `run_migrations`.
pub const LATEST_SCHEMA_VERSION: i64 = 2;

/// One ordered SQLite migration step.
struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "001_initial_rules",
        sql: "
            CREATE TABLE IF NOT EXISTS rules (
                key           TEXT PRIMARY KEY,
                path          TEXT NOT NULL,
                display_name  TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                parent_key    TEXT,
                pending_until INTEGER
            );
        ",
    },
    Migration {
        version: 2,
        name: "002_core_schema",
        sql: "
            CREATE TABLE IF NOT EXISTS applications (
                key          TEXT PRIMARY KEY,
                exe_path     TEXT NOT NULL,
                display_name TEXT NOT NULL,
                first_seen   INTEGER NOT NULL,
                last_seen    INTEGER NOT NULL,
                is_installed INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS application_permissions (
                app_key    TEXT PRIMARY KEY,
                permission TEXT NOT NULL CHECK (permission IN ('allow', 'block', 'temp_allow')),
                expires_at INTEGER,
                reason     TEXT,
                updated_at INTEGER NOT NULL,
                FOREIGN KEY (app_key) REFERENCES applications(key) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS domain_rules (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                app_key    TEXT,
                domain     TEXT NOT NULL,
                action     TEXT NOT NULL CHECK (action IN ('allow', 'block')),
                expires_at INTEGER,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (app_key) REFERENCES applications(key) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_domain_rules_app_domain
                ON domain_rules(app_key, domain);

            CREATE TABLE IF NOT EXISTS connections_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                app_key     TEXT,
                pid         INTEGER NOT NULL,
                protocol    TEXT NOT NULL,
                local_addr  TEXT NOT NULL,
                local_port  INTEGER NOT NULL,
                remote_addr TEXT NOT NULL,
                remote_port INTEGER NOT NULL,
                domain      TEXT,
                state       TEXT NOT NULL,
                observed_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_connections_log_time
                ON connections_log(observed_at);

            CREATE TABLE IF NOT EXISTS traffic_usage (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                app_key      TEXT NOT NULL,
                bucket_start INTEGER NOT NULL,
                bucket_secs  INTEGER NOT NULL,
                rx_bytes     INTEGER NOT NULL DEFAULT 0,
                tx_bytes     INTEGER NOT NULL DEFAULT 0,
                source       TEXT NOT NULL CHECK (source IN ('measured', 'estimated')),
                UNIQUE (app_key, bucket_start, bucket_secs, source)
            );
            CREATE INDEX IF NOT EXISTS idx_traffic_usage_bucket
                ON traffic_usage(bucket_start);

            CREATE TABLE IF NOT EXISTS data_budgets (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                period             TEXT NOT NULL CHECK (period IN ('daily', 'weekly', 'monthly')),
                limit_bytes        INTEGER NOT NULL,
                warn_threshold_pct INTEGER NOT NULL DEFAULT 80,
                limit_action       TEXT NOT NULL CHECK (limit_action IN ('notify', 'throttle', 'block', 'block_period')),
                period_start       INTEGER NOT NULL,
                active             INTEGER NOT NULL DEFAULT 1,
                updated_at         INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS application_allocations (
                app_key            TEXT NOT NULL,
                budget_id          INTEGER NOT NULL,
                limit_bytes        INTEGER NOT NULL,
                warn_threshold_pct INTEGER NOT NULL DEFAULT 80,
                limit_action       TEXT NOT NULL CHECK (limit_action IN ('notify', 'throttle', 'block', 'block_period')),
                updated_at         INTEGER NOT NULL,
                PRIMARY KEY (app_key, budget_id),
                FOREIGN KEY (budget_id) REFERENCES data_budgets(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS policy_configs (
                key        TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS usage_alerts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                kind            TEXT NOT NULL,
                severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
                app_key         TEXT,
                message         TEXT NOT NULL,
                created_at      INTEGER NOT NULL,
                acknowledged_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_usage_alerts_time
                ON usage_alerts(created_at);

            INSERT OR IGNORE INTO policy_configs (key, value_json, updated_at)
            VALUES ('operating_mode', '\"controlled\"', strftime('%s', 'now'));
        ",
    },
];

pub struct RuleDb {
    conn: Connection,
}

/// Return the current Unix timestamp in seconds for migration metadata.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Map a `rules` query row into a `Rule` struct.
fn row_to_rule(r: &rusqlite::Row) -> rusqlite::Result<Rule> {
    Ok(Rule {
        path: r.get(0)?,
        display_name: r.get(1)?,
        created_at: r.get(2)?,
        parent_path: r.get(3)?,
        pending_until: r.get(4)?,
        enforced: false,
        filter_count: 0,
    })
}

/// Apply all pending versioned migrations inside individual transactions.
fn run_migrations(conn: &mut Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )?;

    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;

    for m in MIGRATIONS {
        if m.version <= current {
            continue;
        }
        let tx = conn.transaction()?;
        tx.execute_batch(m.sql)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![m.version, m.name, unix_now()],
        )?;
        tx.commit()?;
    }
    Ok(())
}

impl RuleDb {
    /// Open or create a persistent SQLite database at `path` and run migrations.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// Open an isolated in-memory SQLite database (used by tests) and run migrations.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Configure SQLite pragmas and apply pending schema migrations.
    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        run_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Return the highest applied schema migration version.
    pub fn schema_version(&self) -> rusqlite::Result<i64> {
        self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )
    }

    /// Return all user table names present in the database, sorted alphabetically.
    pub fn list_tables(&self) -> rusqlite::Result<Vec<String>> {
        let mut st = self.conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    /// List all stored block rules ordered by creation time and path.
    pub fn list(&self) -> rusqlite::Result<Vec<Rule>> {
        let mut st = self.conn.prepare(
            "SELECT path, display_name, created_at, (SELECT p.path FROM rules p WHERE p.key = rules.parent_key), pending_until
             FROM rules ORDER BY created_at, path",
        )?;
        let rows = st.query_map([], row_to_rule)?;
        rows.collect()
    }

    /// Fetch a single block rule by normalized executable path.
    pub fn get(&self, path: &str) -> rusqlite::Result<Option<Rule>> {
        self.conn
            .query_row(
                "SELECT path, display_name, created_at, (SELECT p.path FROM rules p WHERE p.key = rules.parent_key), pending_until
                 FROM rules WHERE key = ?1",
                params![normalize(path)],
                row_to_rule,
            )
            .optional()
    }

    /// Insert or replace a block rule keyed by its normalized executable path.
    pub fn insert(&self, rule: &Rule) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO rules (key, path, display_name, created_at, parent_key, pending_until)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                normalize(&rule.path),
                rule.path,
                rule.display_name,
                rule.created_at,
                rule.parent_path.as_deref().map(normalize),
                rule.pending_until
            ],
        )?;
        Ok(())
    }

    /// Deletes the rule and all child rules attached to it. Returns removed paths.
    pub fn delete_tree(&self, path: &str) -> rusqlite::Result<Vec<String>> {
        let key = normalize(path);
        let mut removed = Vec::new();
        {
            let mut st = self.conn.prepare("SELECT path FROM rules WHERE key = ?1 OR parent_key = ?1")?;
            let rows = st.query_map(params![key], |r| r.get::<_, String>(0))?;
            for r in rows {
                removed.push(r?);
            }
        }
        self.conn.execute("DELETE FROM rules WHERE key = ?1 OR parent_key = ?1", params![key])?;
        Ok(removed)
    }

    /// Set/clear probation for a rule and its children.
    pub fn set_pending(&self, path: &str, until: Option<i64>) -> rusqlite::Result<()> {
        let key = normalize(path);
        self.conn.execute(
            "UPDATE rules SET pending_until = ?2 WHERE key = ?1 OR parent_key = ?1",
            params![key, until],
        )?;
        Ok(())
    }

    /// Delete every row from the `rules` table and return the count removed.
    pub fn clear_all(&self) -> rusqlite::Result<usize> {
        self.conn.execute("DELETE FROM rules", [])
    }

    /// Accumulate measured traffic deltas into the `traffic_usage` table inside one transaction.
    /// Each entry is `(app_key, bucket_start, bucket_secs, rx_bytes, tx_bytes)`.
    pub fn add_traffic_deltas(&mut self, deltas: &[(String, i64, i64, u64, u64)]) -> rusqlite::Result<()> {
        if deltas.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT INTO traffic_usage (app_key, bucket_start, bucket_secs, rx_bytes, tx_bytes, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'measured')
                 ON CONFLICT (app_key, bucket_start, bucket_secs, source) DO UPDATE SET
                   rx_bytes = rx_bytes + excluded.rx_bytes,
                   tx_bytes = tx_bytes + excluded.tx_bytes",
            )?;
            for (app_key, bucket_start, bucket_secs, rx, tx_b) in deltas {
                if *rx == 0 && *tx_b == 0 {
                    continue;
                }
                st.execute(params![
                    app_key,
                    bucket_start,
                    bucket_secs,
                    *rx as i64,
                    *tx_b as i64
                ])?;
            }
        }
        tx.commit()
    }

    /// Aggregate measured per-application traffic totals since `since_epoch` alongside today's share.
    pub fn query_app_traffic(&self, since_epoch: i64, today_start: i64) -> rusqlite::Result<Vec<AppTraffic>> {
        let mut st = self.conn.prepare(
            "SELECT
                app_key,
                SUM(rx_bytes),
                SUM(tx_bytes),
                SUM(CASE WHEN bucket_start >= ?2 THEN rx_bytes ELSE 0 END),
                SUM(CASE WHEN bucket_start >= ?2 THEN tx_bytes ELSE 0 END)
             FROM traffic_usage
             WHERE source = 'measured' AND bucket_start >= ?1
             GROUP BY app_key
             ORDER BY (SUM(rx_bytes) + SUM(tx_bytes)) DESC",
        )?;
        let rows = st.query_map(params![since_epoch, today_start], |r| {
            Ok(AppTraffic {
                app_key: r.get(0)?,
                rx_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                tx_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                rx_today: r.get::<_, i64>(3)?.max(0) as u64,
                tx_today: r.get::<_, i64>(4)?.max(0) as u64,
            })
        })?;
        rows.collect()
    }

    /// Aggregate measured traffic into 1-hour UTC buckets starting at `today_start`.
    pub fn query_hourly_traffic(&self, today_start: i64) -> rusqlite::Result<Vec<TrafficBucket>> {
        let mut st = self.conn.prepare(
            "SELECT
                (bucket_start / 3600) * 3600 AS hour_bucket,
                SUM(rx_bytes),
                SUM(tx_bytes)
             FROM traffic_usage
             WHERE source = 'measured' AND bucket_start >= ?1
             GROUP BY hour_bucket
             ORDER BY hour_bucket ASC",
        )?;
        let rows = st.query_map(params![today_start], |r| {
            Ok(TrafficBucket {
                bucket_start: r.get(0)?,
                bucket_secs: 3600,
                rx_bytes: r.get::<_, i64>(1)?.max(0) as u64,
                tx_bytes: r.get::<_, i64>(2)?.max(0) as u64,
            })
        })?;
        rows.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, parent: Option<&str>) -> Rule {
        Rule {
            path: path.into(),
            display_name: "T".into(),
            created_at: 100,
            parent_path: parent.map(|s| s.into()),
            pending_until: None,
            enforced: false,
            filter_count: 0,
        }
    }

    #[test]
    fn insert_list_delete_tree() {
        let db = RuleDb::open_in_memory().unwrap();
        db.insert(&rule("C:\\A\\a.exe", None)).unwrap();
        db.insert(&rule("C:\\A\\helper.exe", Some("c:\\a\\A.exe"))).unwrap();
        db.insert(&rule("C:\\B\\b.exe", None)).unwrap();
        assert_eq!(db.list().unwrap().len(), 3);
        // case-insensitive lookup
        assert!(db.get("c:\\a\\A.EXE").unwrap().is_some());
        let child = db.get("C:\\A\\helper.exe").unwrap().unwrap();
        assert_eq!(child.parent_path.as_deref(), Some("C:\\A\\a.exe"));
        let removed = db.delete_tree("C:\\a\\a.exe").unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(db.list().unwrap().len(), 1);
    }

    #[test]
    fn pending_roundtrip_and_clear() {
        let db = RuleDb::open_in_memory().unwrap();
        db.insert(&rule("C:\\A\\a.exe", None)).unwrap();
        db.set_pending("C:\\A\\a.exe", Some(555)).unwrap();
        assert_eq!(db.get("C:\\A\\a.exe").unwrap().unwrap().pending_until, Some(555));
        db.set_pending("C:\\A\\a.exe", None).unwrap();
        assert_eq!(db.get("C:\\A\\a.exe").unwrap().unwrap().pending_until, None);
        assert_eq!(db.clear_all().unwrap(), 1);
    }

    #[test]
    fn persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!("ephemeter-test-{}", std::process::id()));
        let file = dir.join("t.db");
        {
            let db = RuleDb::open(&file).unwrap();
            db.insert(&rule("C:\\A\\a.exe", None)).unwrap();
            assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        }
        let db = RuleDb::open(&file).unwrap();
        assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(db.list().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn traffic_deltas_accumulate_and_summarize() {
        let mut db = RuleDb::open_in_memory().unwrap();
        let today = 86_400 * 10;
        let yesterday = today - 3600;
        db.add_traffic_deltas(&[
            ("c:\\a\\app.exe".into(), yesterday, 60, 100, 50),
            ("c:\\a\\app.exe".into(), today + 120, 60, 400, 200),
            ("c:\\a\\app.exe".into(), today + 120, 60, 50, 25),
            ("c:\\b\\other.exe".into(), today + 3700, 60, 1000, 10),
        ])
        .unwrap();

        let apps = db.query_app_traffic(yesterday - 60, today).unwrap();
        assert_eq!(apps.len(), 2);
        // Sorted by combined total descending -> other.exe (1010) before app.exe (775)
        assert_eq!(apps[0].app_key, "c:\\b\\other.exe");
        assert_eq!(apps[0].rx_today, 1000);
        assert_eq!(apps[0].tx_today, 10);
        assert_eq!(apps[1].app_key, "c:\\a\\app.exe");
        assert_eq!(apps[1].rx_bytes, 550);
        assert_eq!(apps[1].tx_bytes, 275);
        assert_eq!(apps[1].rx_today, 450);
        assert_eq!(apps[1].tx_today, 225);

        let hourly = db.query_hourly_traffic(today).unwrap();
        assert_eq!(hourly.len(), 2);
        assert_eq!(hourly[0].bucket_start, today);
        assert_eq!(hourly[0].rx_bytes, 450);
        assert_eq!(hourly[0].tx_bytes, 225);
        assert_eq!(hourly[1].bucket_start, today + 3600);
        assert_eq!(hourly[1].rx_bytes, 1000);
    }

    #[test]
    fn migrations_create_core_schema_and_preserve_legacy_rules() {
        let dir = std::env::temp_dir().join(format!("ephemeter-mig-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("legacy.db");
        {
            // Simulate a Milestone 1 DB created before schema_migrations existed.
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch(
                "CREATE TABLE rules (
                    key TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    parent_key TEXT,
                    pending_until INTEGER
                );
                INSERT INTO rules (key, path, display_name, created_at, parent_key, pending_until)
                VALUES ('c:\\legacy\\app.exe', 'C:\\Legacy\\app.exe', 'Legacy App', 42, NULL, NULL);",
            )
            .unwrap();
        }
        let db = RuleDb::open(&file).unwrap();
        assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        let rules = db.list().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].display_name, "Legacy App");

        let tables = db.list_tables().unwrap();
        for expected in [
            "application_allocations",
            "application_permissions",
            "applications",
            "connections_log",
            "data_budgets",
            "domain_rules",
            "policy_configs",
            "rules",
            "schema_migrations",
            "traffic_usage",
            "usage_alerts",
        ] {
            assert!(tables.iter().any(|t| t == expected), "missing table {expected}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
