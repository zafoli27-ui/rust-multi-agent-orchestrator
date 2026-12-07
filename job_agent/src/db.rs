//! Persistance SQLite locale dans `job_agent/memoire/jobs.db`
//! pour la déduplication des offres et le suivi des statuts.

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub id: String,
    pub source: String,
    pub title: String,
    pub company: String,
    pub location: String,
    pub salary: String,
    pub published_at: String,
    pub url: String,
    pub description: String,
    pub score: i32,
    pub score_reason: String,
    pub matched_skills: String,
    pub missing_skills: String,
    pub status: String,
    pub notified: bool,
}

#[derive(Debug, Default)]
pub struct DbStats {
    pub total: i64,
    pub nouvelles: i64,
    pub sauvegardees: i64,
    pub en_preparation: i64,
    pub ignorees: i64,
    pub avg_score: f64,
}

pub struct JobDb {
    conn: Connection,
    pub db_path: PathBuf,
}

/// Calcule un identifiant déterministe FNV-1a 64 bits (hex) pour dédupliquer une offre.
pub fn compute_job_id(company: &str, title: &str, url: &str) -> String {
    let normalized = format!(
        "{}|{}|{}",
        company.trim().to_lowercase(),
        title.trim().to_lowercase(),
        url.trim().to_lowercase()
    );
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in normalized.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

impl JobDb {
    pub fn open(job_agent_dir: &Path) -> Result<Self, rusqlite::Error> {
        let memoire_dir = job_agent_dir.join("memoire");
        let _ = fs::create_dir_all(&memoire_dir);
        let db_path = memoire_dir.join("jobs.db");
        let conn = Connection::open(&db_path)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                company TEXT NOT NULL,
                location TEXT NOT NULL,
                salary TEXT NOT NULL,
                published_at TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT NOT NULL,
                score INTEGER NOT NULL,
                score_reason TEXT NOT NULL,
                matched_skills TEXT NOT NULL,
                missing_skills TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'nouvelle',
                notified INTEGER NOT NULL DEFAULT 0,
                discovered_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
            CREATE INDEX IF NOT EXISTS idx_jobs_score ON jobs(score DESC);",
        )?;

        Ok(Self { conn, db_path })
    }

    pub fn exists(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = self
            .conn
            .query_row("SELECT 1 FROM jobs WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    pub fn insert(&self, job: &JobRecord) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR IGNORE INTO jobs (
                id, source, title, company, location, salary, published_at, url,
                description, score, score_reason, matched_skills, missing_skills,
                status, notified, discovered_at, updated_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17
            )",
            params![
                job.id,
                job.source,
                job.title,
                job.company,
                job.location,
                job.salary,
                job.published_at,
                job.url,
                job.description,
                job.score,
                job.score_reason,
                job.matched_skills,
                job.missing_skills,
                job.status,
                if job.notified { 1 } else { 0 },
                now,
                now
            ],
        )?;
        Ok(())
    }

    pub fn update_status(&self, id: &str, status: &str) -> Result<bool, rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let rows = self.conn.execute(
            "UPDATE jobs SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status, now, id],
        )?;
        Ok(rows > 0)
    }

    pub fn mark_notified(&self, id: &str) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE jobs SET notified = 1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<JobRecord>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT id, source, title, company, location, salary, published_at, url,
                        description, score, score_reason, matched_skills, missing_skills,
                        status, notified
                 FROM jobs WHERE id = ?1",
                params![id],
                |row| {
                    Ok(JobRecord {
                        id: row.get(0)?,
                        source: row.get(1)?,
                        title: row.get(2)?,
                        company: row.get(3)?,
                        location: row.get(4)?,
                        salary: row.get(5)?,
                        published_at: row.get(6)?,
                        url: row.get(7)?,
                        description: row.get(8)?,
                        score: row.get(9)?,
                        score_reason: row.get(10)?,
                        matched_skills: row.get(11)?,
                        missing_skills: row.get(12)?,
                        status: row.get(13)?,
                        notified: row.get::<_, i32>(14)? != 0,
                    })
                },
            )
            .optional()
    }

    pub fn get_stats(&self) -> Result<DbStats, rusqlite::Error> {
        let total: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM jobs", [], |r| r.get(0))?;
        let nouvelles: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'nouvelle'",
            [],
            |r| r.get(0),
        )?;
        let sauvegardees: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'sauvegardee'",
            [],
            |r| r.get(0),
        )?;
        let en_preparation: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'en_preparation'",
            [],
            |r| r.get(0),
        )?;
        let ignorees: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status = 'ignoree'",
            [],
            |r| r.get(0),
        )?;
        let avg_score: f64 = self
            .conn
            .query_row("SELECT COALESCE(AVG(score), 0.0) FROM jobs", [], |r| r.get(0))?;

        Ok(DbStats {
            total,
            nouvelles,
            sauvegardees,
            en_preparation,
            ignorees,
            avg_score,
        })
    }
}
