//! SQLite store of the user's *intent*: which executables are blocked, when,
//! and whether the rule is still on probation. The actual enforcement state
//! lives in WFP; the service reconciles the two at startup.

use crate::models::Rule;
use crate::policy::normalize;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub struct RuleDb {
    conn: Connection,
}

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

impl RuleDb {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS rules (
                key           TEXT PRIMARY KEY,
                path          TEXT NOT NULL,
                display_name  TEXT NOT NULL,
                created_at    INTEGER NOT NULL,
                parent_key    TEXT,
                pending_until INTEGER
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn list(&self) -> rusqlite::Result<Vec<Rule>> {
        let mut st = self.conn.prepare(
            "SELECT path, display_name, created_at, (SELECT p.path FROM rules p WHERE p.key = rules.parent_key), pending_until
             FROM rules ORDER BY created_at, path",
        )?;
        let rows = st.query_map([], row_to_rule)?;
        rows.collect()
    }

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

    pub fn clear_all(&self) -> rusqlite::Result<usize> {
        self.conn.execute("DELETE FROM rules", [])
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
        let dir = std::env::temp_dir().join(format!("nc-test-{}", std::process::id()));
        let file = dir.join("t.db");
        {
            let db = RuleDb::open(&file).unwrap();
            db.insert(&rule("C:\\A\\a.exe", None)).unwrap();
        }
        let db = RuleDb::open(&file).unwrap();
        assert_eq!(db.list().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
