use crate::models::{Finding, Severity};
use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;
use uuid::Uuid;

pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL, severity TEXT NOT NULL, evidence TEXT NOT NULL, created_at_unix INTEGER NOT NULL);")?;
        Ok(Self { conn })
    }
    pub fn insert_finding(&self, finding: &Finding) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO findings VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                finding.id.to_string(),
                finding.title,
                finding.target,
                format!("{:?}", finding.severity).to_uppercase(),
                serde_json::to_string(&finding.evidence)?,
                finding.created_at_unix
            ],
        )?;
        Ok(())
    }
    pub fn findings(&self) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare("SELECT id,title,target,severity,evidence,created_at_unix FROM findings ORDER BY created_at_unix ASC")?;
        let rows = stmt.query_map([], |row| {
            let sev: String = row.get(3)?;
            let severity = match sev.as_str() {
                "CRITICAL" => Severity::Critical,
                "HIGH" => Severity::High,
                "MEDIUM" => Severity::Medium,
                "LOW" => Severity::Low,
                _ => Severity::Info,
            };
            let evidence: String = row.get(4)?;
            Ok(Finding {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_else(|_| Uuid::nil()),
                title: row.get(1)?,
                target: row.get(2)?,
                severity,
                evidence: serde_json::from_str(&evidence).unwrap_or_default(),
                created_at_unix: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}
