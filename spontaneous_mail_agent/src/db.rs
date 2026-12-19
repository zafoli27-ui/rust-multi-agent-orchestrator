//! Persistance SQLite dédiée dans `spontaneous_mail_agent/data/spontaneous.db` :
//! - `prospects` (déduplication stricte `UNIQUE` sur `domain`, contexte entreprise & `portal_only`)
//! - `spontaneous_settings` (`auto_send_enabled`, `daily_limit`, `min_delay_mins`, `max_delay_mins`,
//!   `auto_hunt_enabled`, `auto_hunt_sector_idx`, `auto_hunt_last_date`)
//! - `send_log` (suivi des envois par date `YYYY-MM-DD` pour le plafond quotidien et le warm-up)
//! - `imap_seen_uids` (suivi des UID IMAP déjà traités)

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const STATUS_DISCOVERED: &str = "discovered";
pub const STATUS_DRAFTED: &str = "drafted";
pub const STATUS_APPROVED: &str = "approved";
pub const STATUS_SENT: &str = "sent";
pub const STATUS_REPLIED: &str = "replied";
pub const STATUS_BOUNCED: &str = "bounced";
pub const STATUS_IGNORED: &str = "ignored";
pub const STATUS_PORTAL_ONLY: &str = "portal_only";
pub const STATUS_PORTAL_ENQUEUED: &str = "portal_enqueued";
pub const STATUS_PORTAL_SUBMITTED: &str = "portal_submitted";

pub const DEFAULT_AUTO_SEND_ENABLED: bool = false;
pub const DEFAULT_AUTO_HUNT_ENABLED: bool = false;
pub const DEFAULT_DAILY_LIMIT: i32 = 5;
pub const DEFAULT_MIN_DELAY_MINS: i32 = 8;
pub const DEFAULT_MAX_DELAY_MINS: i32 = 20;
pub const MIN_DAILY_LIMIT: i32 = 1;
pub const MAX_DAILY_LIMIT: i32 = 30;

const PROSPECT_SELECT_COLS: &str = "id, company, domain, email, sector, language, source, status, \
                                    subject, body, careers_url, company_context, recruiter_name, \
                                    source_url, created_at, sent_at";

#[derive(Debug, Clone)]
pub struct Prospect {
    pub id: i64,
    pub company: String,
    pub domain: String,
    pub email: String,
    pub sector: String,
    pub language: String,
    pub source: String,
    pub status: String,
    pub subject: String,
    pub body: String,
    pub careers_url: String,
    pub company_context: String,
    pub recruiter_name: String,
    pub source_url: String,
    #[allow(dead_code)]
    pub created_at: String,
    #[allow(dead_code)]
    pub sent_at: Option<String>,
}

/// Données d'insertion structurées pour un nouveau prospect (évite les signatures à 11 paramètres).
#[derive(Debug, Clone)]
pub struct NewProspect<'a> {
    pub company: &'a str,
    pub domain: &'a str,
    pub email: &'a str,
    pub sector: &'a str,
    pub language: &'a str,
    pub source: &'a str,
    pub status: &'a str,
    pub careers_url: &'a str,
    pub company_context: &'a str,
    pub recruiter_name: &'a str,
    pub source_url: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpontaneousSettings {
    pub auto_send_enabled: bool,
    pub daily_limit: i32,
    pub min_delay_mins: i32,
    pub max_delay_mins: i32,
    pub auto_hunt_enabled: bool,
    pub auto_hunt_sector_idx: usize,
    pub auto_hunt_last_date: String,
}

impl Default for SpontaneousSettings {
    fn default() -> Self {
        Self {
            auto_send_enabled: DEFAULT_AUTO_SEND_ENABLED,
            daily_limit: DEFAULT_DAILY_LIMIT,
            min_delay_mins: DEFAULT_MIN_DELAY_MINS,
            max_delay_mins: DEFAULT_MAX_DELAY_MINS,
            auto_hunt_enabled: DEFAULT_AUTO_HUNT_ENABLED,
            auto_hunt_sector_idx: 0,
            auto_hunt_last_date: String::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct DbStats {
    pub total: i64,
    pub discovered: i64,
    pub drafted: i64,
    pub approved: i64,
    pub sent: i64,
    pub replied: i64,
    pub bounced: i64,
    pub ignored: i64,
    pub portal_only: i64,
}

pub struct SpontaneousDb {
    conn: Connection,
    pub db_path: PathBuf,
}

/// Normalise un domaine en minuscules sans protocole, chemin ni préfixe `www.`.
pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_lowercase();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host_no_port = host.split(':').next().unwrap_or(host);
    host_no_port
        .strip_prefix("www.")
        .unwrap_or(host_no_port)
        .trim_matches('.')
        .to_string()
}

impl SpontaneousDb {
    pub fn open(agent_dir: &Path) -> Result<Self, rusqlite::Error> {
        let data_dir = agent_dir.join("data");
        let _ = fs::create_dir_all(&data_dir);
        let db_path = data_dir.join("spontaneous.db");
        let conn = Connection::open(&db_path)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS prospects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company TEXT NOT NULL,
                domain TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL,
                sector TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT 'fr',
                source TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'discovered',
                subject TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL DEFAULT '',
                careers_url TEXT NOT NULL DEFAULT '',
                company_context TEXT NOT NULL DEFAULT '',
                recruiter_name TEXT NOT NULL DEFAULT '',
                source_url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sent_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_prospects_status ON prospects(status);

            CREATE TABLE IF NOT EXISTS spontaneous_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS send_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prospect_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                recipient_email TEXT NOT NULL,
                sent_date TEXT NOT NULL,
                sent_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_send_log_date ON send_log(sent_date);

            CREATE TABLE IF NOT EXISTS imap_seen_uids (
                uid INTEGER PRIMARY KEY,
                mailbox TEXT NOT NULL,
                seen_at TEXT NOT NULL
            );",
        )?;

        Self::migrate_prospects_columns(&conn)?;

        let db = Self { conn, db_path };
        db.seed_default_settings()?;
        Ok(db)
    }

    fn migrate_prospects_columns(conn: &Connection) -> Result<(), rusqlite::Error> {
        let mut stmt = conn.prepare("PRAGMA table_info(prospects)")?;
        let existing: HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        if !existing.contains("careers_url") {
            conn.execute(
                "ALTER TABLE prospects ADD COLUMN careers_url TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !existing.contains("company_context") {
            conn.execute(
                "ALTER TABLE prospects ADD COLUMN company_context TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !existing.contains("recruiter_name") {
            conn.execute(
                "ALTER TABLE prospects ADD COLUMN recruiter_name TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !existing.contains("source_url") {
            conn.execute(
                "ALTER TABLE prospects ADD COLUMN source_url TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        Ok(())
    }

    fn seed_default_settings(&self) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let env_daily_limit = env::var("SPONTANEOUS_DAILY_LIMIT")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(MIN_DAILY_LIMIT, MAX_DAILY_LIMIT))
            .unwrap_or(DEFAULT_DAILY_LIMIT);

        let defaults = [
            (
                "auto_send_enabled",
                if DEFAULT_AUTO_SEND_ENABLED {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
            ),
            ("daily_limit", env_daily_limit.to_string()),
            ("min_delay_mins", DEFAULT_MIN_DELAY_MINS.to_string()),
            ("max_delay_mins", DEFAULT_MAX_DELAY_MINS.to_string()),
            (
                "auto_hunt_enabled",
                if DEFAULT_AUTO_HUNT_ENABLED {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
            ),
            ("auto_hunt_sector_idx", "0".to_string()),
            ("auto_hunt_last_date", String::new()),
        ];

        for (k, v) in defaults {
            self.conn.execute(
                "INSERT OR IGNORE INTO spontaneous_settings (key, value, updated_at)
                 VALUES (?1, ?2, ?3)",
                params![k, v, now],
            )?;
        }
        Ok(())
    }

    fn get_setting_raw(&self, key: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT value FROM spontaneous_settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
    }

    fn set_setting_raw(&self, key: &str, value: &str) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO spontaneous_settings (key, value, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn get_settings(&self) -> Result<SpontaneousSettings, rusqlite::Error> {
        let auto_send_enabled = self
            .get_setting_raw("auto_send_enabled")?
            .map(|v| matches!(v.trim().to_lowercase().as_str(), "true" | "1" | "on"))
            .unwrap_or(DEFAULT_AUTO_SEND_ENABLED);
        let daily_limit = self
            .get_setting_raw("daily_limit")?
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(MIN_DAILY_LIMIT, MAX_DAILY_LIMIT))
            .unwrap_or(DEFAULT_DAILY_LIMIT);
        let min_delay_mins = self
            .get_setting_raw("min_delay_mins")?
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(1, 120))
            .unwrap_or(DEFAULT_MIN_DELAY_MINS);
        let max_delay_mins = self
            .get_setting_raw("max_delay_mins")?
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(min_delay_mins, 180))
            .unwrap_or(DEFAULT_MAX_DELAY_MINS.max(min_delay_mins));
        let auto_hunt_enabled = self
            .get_setting_raw("auto_hunt_enabled")?
            .map(|v| matches!(v.trim().to_lowercase().as_str(), "true" | "1" | "on"))
            .unwrap_or(DEFAULT_AUTO_HUNT_ENABLED);
        let auto_hunt_sector_idx = self
            .get_setting_raw("auto_hunt_sector_idx")?
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let auto_hunt_last_date = self
            .get_setting_raw("auto_hunt_last_date")?
            .unwrap_or_default();

        Ok(SpontaneousSettings {
            auto_send_enabled,
            daily_limit,
            min_delay_mins,
            max_delay_mins,
            auto_hunt_enabled,
            auto_hunt_sector_idx,
            auto_hunt_last_date,
        })
    }

    pub fn set_auto_send_enabled(
        &self,
        enabled: bool,
    ) -> Result<SpontaneousSettings, rusqlite::Error> {
        self.set_setting_raw("auto_send_enabled", if enabled { "true" } else { "false" })?;
        self.get_settings()
    }

    pub fn set_auto_hunt_enabled(
        &self,
        enabled: bool,
    ) -> Result<SpontaneousSettings, rusqlite::Error> {
        self.set_setting_raw("auto_hunt_enabled", if enabled { "true" } else { "false" })?;
        self.get_settings()
    }

    pub fn advance_hunt_sector(&self, sector_count: usize) -> Result<usize, rusqlite::Error> {
        let count = sector_count.max(1);
        let cur = self.get_settings()?.auto_hunt_sector_idx;
        let next = (cur + 1) % count;
        self.set_setting_raw("auto_hunt_sector_idx", &next.to_string())?;
        Ok(next)
    }

    pub fn set_auto_hunt_last_date(&self, date_ymd: &str) -> Result<(), rusqlite::Error> {
        self.set_setting_raw("auto_hunt_last_date", date_ymd.trim())
    }

    pub fn set_daily_limit(&self, limit: i32) -> Result<SpontaneousSettings, rusqlite::Error> {
        let clamped = limit.clamp(MIN_DAILY_LIMIT, MAX_DAILY_LIMIT);
        self.set_setting_raw("daily_limit", &clamped.to_string())?;
        self.get_settings()
    }

    pub fn adjust_daily_limit(&self, delta: i32) -> Result<SpontaneousSettings, rusqlite::Error> {
        let cur = self.get_settings()?;
        self.set_daily_limit(cur.daily_limit + delta)
    }

    /// Vérifie si un domaine existe déjà dans `prospects` (garantie 1 envoi max par domaine).
    #[allow(dead_code)]
    pub fn domain_exists(&self, domain: &str) -> Result<bool, rusqlite::Error> {
        let norm = normalize_domain(domain);
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM prospects WHERE domain = ?1",
                params![norm],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Retourne l'ensemble de tous les domaines déjà connus dans `spontaneous.db`.
    pub fn list_existing_domains(&self) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT domain FROM prospects")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(Result::ok)
            .map(|d| normalize_domain(&d))
            .collect();
        Ok(rows)
    }

    /// Retourne l'ensemble de toutes les adresses courriel non vides déjà présentes en base.
    pub fn list_existing_emails(&self) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT email FROM prospects WHERE TRIM(email) != ''")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(Result::ok)
            .map(|e| e.trim().to_lowercase())
            .collect();
        Ok(rows)
    }

    /// Vérifie si une adresse courriel existe déjà dans `prospects`.
    pub fn email_exists(&self, email: &str) -> Result<bool, rusqlite::Error> {
        let norm = email.trim().to_lowercase();
        if norm.is_empty() {
            return Ok(false);
        }
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM prospects WHERE LOWER(TRIM(email)) = ?1",
                params![norm],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Insère un nouveau prospect complet (incluant `recruiter_name` et `source_url`) avec
    /// déduplication stricte par `email` ET `domain`.
    pub fn insert_prospect_detailed(
        &self,
        input: &NewProspect<'_>,
    ) -> Result<Option<i64>, rusqlite::Error> {
        let norm_domain = normalize_domain(input.domain);
        let norm_email = input.email.trim().to_lowercase();
        if !norm_email.is_empty() && self.email_exists(&norm_email)? {
            return Ok(None);
        }
        let lang = if input.language.eq_ignore_ascii_case("en") {
            "en"
        } else {
            "fr"
        };
        let now = Utc::now().to_rfc3339();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO prospects (
                company, domain, email, sector, language, source, status,
                subject, body, careers_url, company_context, recruiter_name, source_url, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', '', ?8, ?9, ?10, ?11, ?12)",
            params![
                input.company.trim(),
                norm_domain,
                norm_email,
                input.sector.trim(),
                lang,
                input.source.trim(),
                input.status,
                input.careers_url.trim(),
                input.company_context.trim(),
                input.recruiter_name.trim(),
                input.source_url.trim(),
                now
            ],
        )?;
        if inserted == 0 {
            return Ok(None);
        }
        Ok(Some(self.conn.last_insert_rowid()))
    }

    /// Insère un nouveau prospect avec ses champs standard (`careers_url`, `company_context`, `status`).
    /// Retourne `Ok(Some(id))` si inséré, `Ok(None)` si le domaine ou l'email existait déjà.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_prospect_full(
        &self,
        company: &str,
        domain: &str,
        email: &str,
        sector: &str,
        language: &str,
        source: &str,
        status: &str,
        careers_url: &str,
        company_context: &str,
    ) -> Result<Option<i64>, rusqlite::Error> {
        self.insert_prospect_detailed(&NewProspect {
            company,
            domain,
            email,
            sector,
            language,
            source,
            status,
            careers_url,
            company_context,
            recruiter_name: "",
            source_url: "",
        })
    }

    /// Insère un nouveau prospect standard (`status = discovered`).
    #[allow(dead_code)]
    pub fn insert_prospect(
        &self,
        company: &str,
        domain: &str,
        email: &str,
        sector: &str,
        language: &str,
        source: &str,
    ) -> Result<Option<i64>, rusqlite::Error> {
        self.insert_prospect_full(
            company,
            domain,
            email,
            sector,
            language,
            source,
            STATUS_DISCOVERED,
            "",
            "",
        )
    }

    /// Insère une entreprise sans courriel public mais disposant d'un portail carrières/ATS (`portal_only`).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_portal_only_prospect(
        &self,
        company: &str,
        domain: &str,
        sector: &str,
        language: &str,
        source: &str,
        careers_url: &str,
        company_context: &str,
    ) -> Result<Option<i64>, rusqlite::Error> {
        self.insert_prospect_full(
            company,
            domain,
            "",
            sector,
            language,
            source,
            STATUS_PORTAL_ONLY,
            careers_url,
            company_context,
        )
    }

    fn row_to_prospect(row: &rusqlite::Row<'_>) -> Result<Prospect, rusqlite::Error> {
        Ok(Prospect {
            id: row.get(0)?,
            company: row.get(1)?,
            domain: row.get(2)?,
            email: row.get(3)?,
            sector: row.get(4)?,
            language: row.get(5)?,
            source: row.get(6)?,
            status: row.get(7)?,
            subject: row.get(8)?,
            body: row.get(9)?,
            careers_url: row.get(10)?,
            company_context: row.get(11)?,
            recruiter_name: row.get(12)?,
            source_url: row.get(13)?,
            created_at: row.get(14)?,
            sent_at: row.get(15)?,
        })
    }

    pub fn get_prospect(&self, id: i64) -> Result<Option<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects WHERE id = ?1",
            PROSPECT_SELECT_COLS
        );
        self.conn
            .query_row(&sql, params![id], Self::row_to_prospect)
            .optional()
    }

    pub fn save_draft(&self, id: i64, subject: &str, body: &str) -> Result<bool, rusqlite::Error> {
        let rows = self.conn.execute(
            "UPDATE prospects SET subject = ?1, body = ?2, status = ?3 WHERE id = ?4",
            params![subject.trim(), body.trim(), STATUS_DRAFTED, id],
        )?;
        Ok(rows > 0)
    }

    pub fn update_language(&self, id: i64, language: &str) -> Result<bool, rusqlite::Error> {
        let lang = if language.eq_ignore_ascii_case("en") {
            "en"
        } else {
            "fr"
        };
        let rows = self.conn.execute(
            "UPDATE prospects SET language = ?1 WHERE id = ?2",
            params![lang, id],
        )?;
        Ok(rows > 0)
    }

    /// Place un prospect valide (avec adresse courriel non vide) en statut `approved`
    /// pour l'envoi progressif en arrière-plan.
    pub fn approve_prospect(&self, id: i64) -> Result<bool, rusqlite::Error> {
        let rows = self.conn.execute(
            "UPDATE prospects
             SET status = ?1
             WHERE id = ?2
               AND TRIM(email) != ''
               AND status IN ('discovered', 'drafted', 'approved')",
            params![STATUS_APPROVED, id],
        )?;
        Ok(rows > 0)
    }

    /// Retourne le plus ancien prospect `approved` prêt à être expédié (FIFO).
    pub fn next_approved_prospect(&self) -> Result<Option<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects
             WHERE status = ?1 AND TRIM(email) != ''
             ORDER BY id ASC
             LIMIT 1",
            PROSPECT_SELECT_COLS
        );
        self.conn
            .query_row(&sql, params![STATUS_APPROVED], Self::row_to_prospect)
            .optional()
    }

    pub fn update_status(&self, id: i64, status: &str) -> Result<bool, rusqlite::Error> {
        let rows = self.conn.execute(
            "UPDATE prospects SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        Ok(rows > 0)
    }

    pub fn mark_sent(
        &self,
        prospect: &Prospect,
        sent_date_ymd: &str,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE prospects SET status = ?1, sent_at = ?2 WHERE id = ?3",
            params![STATUS_SENT, now, prospect.id],
        )?;
        self.conn.execute(
            "INSERT INTO send_log (prospect_id, domain, recipient_email, sent_date, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                prospect.id,
                prospect.domain,
                prospect.email,
                sent_date_ymd,
                now
            ],
        )?;
        Ok(())
    }

    pub fn count_sent_on_date(&self, date_ymd: &str) -> Result<i32, rusqlite::Error> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM send_log WHERE sent_date = ?1",
            params![date_ymd],
            |r| r.get(0),
        )?;
        Ok(count as i32)
    }

    /// Vérifie si le plafond quotidien autorise encore un envoi aujourd'hui (`used < daily_limit`).
    pub fn can_send_on_date(&self, date_ymd: &str) -> Result<(bool, i32, i32), rusqlite::Error> {
        let settings = self.get_settings()?;
        let used = self.count_sent_on_date(date_ymd)?;
        Ok((used < settings.daily_limit, used, settings.daily_limit))
    }

    /// Liste la file d'attente active (`discovered`, `drafted`, `approved`).
    pub fn list_queue(&self, limit: usize) -> Result<Vec<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects
             WHERE status IN ('discovered', 'drafted', 'approved')
             ORDER BY CASE status WHEN 'approved' THEN 0 WHEN 'drafted' THEN 1 ELSE 2 END, id DESC
             LIMIT ?1",
            PROSPECT_SELECT_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit as i64], Self::row_to_prospect)?;
        rows.collect()
    }

    /// Liste les entreprises classées `portal_only` (portail carrières/ATS sans courriel public)
    /// pas encore envoyées au worker ATS (ordre FIFO).
    pub fn list_pending_portals(&self, limit: usize) -> Result<Vec<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects
             WHERE status = ?1 AND TRIM(careers_url) != ''
             ORDER BY id ASC
             LIMIT ?2",
            PROSPECT_SELECT_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![STATUS_PORTAL_ONLY, limit as i64],
            Self::row_to_prospect,
        )?;
        rows.collect()
    }

    pub fn mark_portal_enqueued(&self, id: i64) -> Result<bool, rusqlite::Error> {
        self.update_status(id, STATUS_PORTAL_ENQUEUED)
    }

    pub fn mark_portal_submitted(&self, id: i64) -> Result<bool, rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let rows = self.conn.execute(
            "UPDATE prospects SET status = ?1, sent_at = ?2 WHERE id = ?3",
            params![STATUS_PORTAL_SUBMITTED, now, id],
        )?;
        Ok(rows > 0)
    }

    /// Liste les entreprises classées `portal_only` (portail carrières/ATS sans courriel public).
    #[allow(dead_code)]
    pub fn list_portal_only(&self, limit: usize) -> Result<Vec<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects
             WHERE status = ?1
             ORDER BY id DESC
             LIMIT ?2",
            PROSPECT_SELECT_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![STATUS_PORTAL_ONLY, limit as i64],
            Self::row_to_prospect,
        )?;
        rows.collect()
    }

    /// Retourne les domaines déjà contactés (`sent` ou `replied`) pour le suivi IMAP.
    pub fn list_sent_domains(&self) -> Result<Vec<Prospect>, rusqlite::Error> {
        let sql = format!(
            "SELECT {} FROM prospects WHERE status IN ('sent', 'replied')",
            PROSPECT_SELECT_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::row_to_prospect)?;
        rows.collect()
    }

    pub fn list_seen_imap_uids(&self) -> Result<HashSet<u32>, rusqlite::Error> {
        let mut stmt = self.conn.prepare("SELECT uid FROM imap_seen_uids")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, i64>(0))?
            .filter_map(Result::ok)
            .filter_map(|u| u32::try_from(u).ok())
            .collect();
        Ok(rows)
    }

    pub fn is_imap_uid_seen(&self, uid: u32) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM imap_seen_uids WHERE uid = ?1",
                params![uid as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn mark_imap_uid_seen(&self, uid: u32, mailbox: &str) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR IGNORE INTO imap_seen_uids (uid, mailbox, seen_at)
             VALUES (?1, ?2, ?3)",
            params![uid as i64, mailbox, now],
        )?;
        Ok(())
    }

    pub fn get_stats(&self) -> Result<DbStats, rusqlite::Error> {
        let count_status = |st: &str| -> Result<i64, rusqlite::Error> {
            self.conn.query_row(
                "SELECT COUNT(*) FROM prospects WHERE status = ?1",
                params![st],
                |r| r.get(0),
            )
        };
        let total: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM prospects", [], |r| r.get(0))?;
        Ok(DbStats {
            total,
            discovered: count_status(STATUS_DISCOVERED)?,
            drafted: count_status(STATUS_DRAFTED)?,
            approved: count_status(STATUS_APPROVED)?,
            sent: count_status(STATUS_SENT)?,
            replied: count_status(STATUS_REPLIED)?,
            bounced: count_status(STATUS_BOUNCED)?,
            ignored: count_status(STATUS_IGNORED)?,
            portal_only: count_status(STATUS_PORTAL_ONLY)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_agent_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge")
            .as_nanos();
        let dir = env::temp_dir().join(format!("spontaneous_db_test_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).expect("mkdir temp");
        dir
    }

    #[test]
    fn domain_deduplication_and_daily_quota_are_enforced_in_sqlite() {
        let dir = temp_agent_dir("dedup_quota");
        let db = SpontaneousDb::open(&dir).expect("open db");

        // 1. Déduplication stricte sur `domain` (insensible à la casse / www / https)
        let id1 = db
            .insert_prospect(
                "Acme Cyber",
                "https://www.AcmeCyber.example/careers",
                "rh@acmecyber.example",
                "MSSP / SOC",
                "fr",
                "manual",
            )
            .expect("insert 1");
        assert!(id1.is_some());
        assert!(db.domain_exists("acmecyber.example").unwrap());

        let dup = db
            .insert_prospect(
                "Acme Cyber Duplicate",
                "acmecyber.example",
                "careers@acmecyber.example",
                "MSSP / SOC",
                "fr",
                "discover",
            )
            .expect("insert dup");
        assert!(
            dup.is_none(),
            "un second prospect sur le même domaine doit être ignoré"
        );

        // 2. Plafond quotidien strict via `spontaneous_settings` + `send_log`
        db.set_daily_limit(2).expect("limit 2");
        let today = "2026-12-14";
        let (allowed0, used0, lim0) = db.can_send_on_date(today).unwrap();
        assert!(allowed0);
        assert_eq!((used0, lim0), (0, 2));

        let p1 = db.get_prospect(id1.unwrap()).unwrap().unwrap();
        db.mark_sent(&p1, today).unwrap();
        let id2 = db
            .insert_prospect(
                "Beta Sec",
                "betasec.example",
                "jobs@betasec.example",
                "SaaS",
                "en",
                "manual",
            )
            .unwrap()
            .unwrap();
        let p2 = db.get_prospect(id2).unwrap().unwrap();
        db.mark_sent(&p2, today).unwrap();

        let (allowed_after, used_after, lim_after) = db.can_send_on_date(today).unwrap();
        assert!(!allowed_after);
        assert_eq!((used_after, lim_after), (2, 2));

        // Le lendemain, le quota repart à 0
        let (allowed_next, used_next, _) = db.can_send_on_date("2026-12-15").unwrap();
        assert!(allowed_next);
        assert_eq!(used_next, 0);

        // 3. UID IMAP déjà vu
        assert!(!db.is_imap_uid_seen(42).unwrap());
        db.mark_imap_uid_seen(42, "INBOX").unwrap();
        assert!(db.is_imap_uid_seen(42).unwrap());

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_persist_across_reopen() {
        let dir = temp_agent_dir("settings");
        {
            let db = SpontaneousDb::open(&dir).expect("open");
            let def = db.get_settings().unwrap();
            assert!(!def.auto_send_enabled);
            assert!(!def.auto_hunt_enabled);
            assert_eq!(def.auto_hunt_sector_idx, 0);
            assert_eq!(def.min_delay_mins, 8);
            assert_eq!(def.max_delay_mins, 20);

            db.set_auto_send_enabled(true).unwrap();
            db.set_auto_hunt_enabled(true).unwrap();
            db.advance_hunt_sector(8).unwrap();
            db.set_auto_hunt_last_date("2026-12-14").unwrap();
            db.set_daily_limit(7).unwrap();
            db.adjust_daily_limit(-2).unwrap();
        }
        let reopened = SpontaneousDb::open(&dir).expect("reopen");
        let loaded = reopened.get_settings().unwrap();
        assert!(loaded.auto_send_enabled);
        assert!(loaded.auto_hunt_enabled);
        assert_eq!(loaded.auto_hunt_sector_idx, 1);
        assert_eq!(loaded.auto_hunt_last_date, "2026-12-14");
        assert_eq!(loaded.daily_limit, 5);

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn approved_queue_is_fifo_and_portal_only_cannot_be_approved() {
        let dir = temp_agent_dir("approved_portal");
        let db = SpontaneousDb::open(&dir).expect("open db");

        let portal_id = db
            .insert_portal_only_prospect(
                "MegaAir",
                "megaair.example",
                "Aviation",
                "en",
                "hunt",
                "https://megaair.myworkdayjobs.com/careers",
                "Compagnie aérienne basée à Montréal.",
            )
            .unwrap()
            .unwrap();
        let portal = db.get_prospect(portal_id).unwrap().unwrap();
        assert_eq!(portal.status, STATUS_PORTAL_ONLY);
        assert_eq!(
            portal.careers_url,
            "https://megaair.myworkdayjobs.com/careers"
        );
        assert!(
            !db.approve_prospect(portal_id).unwrap(),
            "un prospect portal_only sans courriel ne doit jamais passer en approved"
        );

        let id_a = db
            .insert_prospect_full(
                "AlphaSec",
                "alphasec.example",
                "rh@alphasec.example",
                "MSSP",
                "fr",
                "hunt",
                STATUS_DRAFTED,
                "https://alphasec.example/carrieres",
                "MSSP spécialisé SOC à Montréal.",
            )
            .unwrap()
            .unwrap();
        let id_b = db
            .insert_prospect_full(
                "BetaSec",
                "betasec.example",
                "careers@betasec.example",
                "SaaS",
                "en",
                "hunt",
                STATUS_DRAFTED,
                "",
                "Éditeur SaaS cloud.",
            )
            .unwrap()
            .unwrap();

        assert!(db.approve_prospect(id_a).unwrap());
        assert!(db.approve_prospect(id_b).unwrap());

        // FIFO : id_a sort en premier
        let first = db.next_approved_prospect().unwrap().unwrap();
        assert_eq!(first.id, id_a);
        db.mark_sent(&first, "2026-12-14").unwrap();

        // Puis id_b
        let second = db.next_approved_prospect().unwrap().unwrap();
        assert_eq!(second.id, id_b);

        // Changement de langue persisté
        assert!(db.update_language(id_b, "fr").unwrap());
        assert_eq!(db.get_prospect(id_b).unwrap().unwrap().language, "fr");

        let stats = db.get_stats().unwrap();
        assert_eq!(stats.portal_only, 1);
        assert_eq!(stats.approved, 1);
        assert_eq!(stats.sent, 1);
        assert_eq!(db.list_existing_domains().unwrap().len(), 3);

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_migration_adds_recruiter_name_and_source_url_and_deduplicates_email() {
        let dir = temp_agent_dir("migrate_recruiter");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("spontaneous.db");

        // Simule une ancienne base SQLite sans `recruiter_name` ni `source_url`
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE prospects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    company TEXT NOT NULL,
                    domain TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL,
                    sector TEXT NOT NULL,
                    language TEXT NOT NULL DEFAULT 'fr',
                    source TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'discovered',
                    subject TEXT NOT NULL DEFAULT '',
                    body TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    sent_at TEXT
                );",
            )
            .unwrap();
        }

        // L'ouverture via SpontaneousDb::open doit migrer les colonnes automatiquement
        let db = SpontaneousDb::open(&dir).expect("open & migrate legacy db");
        let id = db
            .insert_prospect_detailed(&NewProspect {
                company: "NordSecure",
                domain: "nordsecure.ca",
                email: "marc.tremblay@nordsecure.ca",
                sector: "Cybersécurité",
                language: "fr",
                source: "linkedin_post",
                status: STATUS_DISCOVERED,
                careers_url: "",
                company_context: "Poste analyste SOC junior à Montréal.",
                recruiter_name: "Marc Tremblay",
                source_url: "https://www.linkedin.com/posts/marc-tremblay_soc-montreal-activity-123",
            })
            .unwrap()
            .expect("insert linkedin prospect");

        let loaded = db.get_prospect(id).unwrap().unwrap();
        assert_eq!(loaded.recruiter_name, "Marc Tremblay");
        assert_eq!(
            loaded.source_url,
            "https://www.linkedin.com/posts/marc-tremblay_soc-montreal-activity-123"
        );
        assert_eq!(loaded.source, "linkedin_post");

        // Déduplication par courriel même si un autre sous-domaine est soumis
        let dup_email = db
            .insert_prospect_detailed(&NewProspect {
                company: "NordSecure Alt",
                domain: "autre-domaine.ca",
                email: "MARC.TREMBLAY@nordsecure.ca",
                sector: "Cybersécurité",
                language: "fr",
                source: "linkedin_post",
                status: STATUS_DISCOVERED,
                careers_url: "",
                company_context: "Doublon email",
                recruiter_name: "Marc",
                source_url: "https://www.linkedin.com/posts/dup",
            })
            .unwrap();
        assert!(dup_email.is_none());
        assert!(
            db.list_existing_emails()
                .unwrap()
                .contains("marc.tremblay@nordsecure.ca")
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
