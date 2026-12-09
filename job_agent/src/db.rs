//! Persistance SQLite locale dans `job_agent/memoire/jobs.db`
//! pour la déduplication stricte des offres, le suivi des statuts et le registre `cv_registry`.

use chrono::Utc;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub row_id: i64,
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

#[derive(Debug, Clone)]
pub struct CvRegistryEntry {
    pub chemin_pdf: String,
    pub famille_poste: String,
    pub mots_cles: Vec<String>,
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

/// Normalise un champ texte pour la déduplication : minuscules, suppression des suffixes
/// entre parenthèses (ex. `(TI)`, `(QC)`, `(H/F)`), préfixes `emplacement`/`lieu` et ponctuation.
pub fn normalize_dedup_field(raw: &str) -> String {
    static RE_PARENS: OnceLock<Regex> = OnceLock::new();
    let re_parens = RE_PARENS.get_or_init(|| Regex::new(r"\([^)]*\)").expect("regex valide"));
    let without_parens = re_parens.replace_all(raw, " ");
    let lower = without_parens.trim().to_lowercase();
    let stripped = lower
        .trim_start_matches("emplacement")
        .trim_start_matches("lieu")
        .trim();
    let cleaned: String = stripped
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Calcule un identifiant déterministe FNV-1a 64 bits (hex) sur le triplet normalisé
/// `(entreprise, titre, localisation)` afin d'éliminer les doublons quasi identiques.
pub fn compute_job_id(company: &str, title: &str, location: &str) -> String {
    let normalized = format!(
        "{}|{}|{}",
        normalize_dedup_field(company),
        normalize_dedup_field(title),
        normalize_dedup_field(location)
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
            CREATE INDEX IF NOT EXISTS idx_jobs_score ON jobs(score DESC);

            CREATE TABLE IF NOT EXISTS cv_registry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chemin_pdf TEXT NOT NULL UNIQUE,
                langue TEXT NOT NULL,
                famille_poste TEXT NOT NULL,
                mots_cles_json TEXT NOT NULL,
                date_creation TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cv_registry_langue ON cv_registry(langue);",
        )?;

        let db = Self { conn, db_path };
        if let Ok(removed) = db.deduplicate_existing()
            && removed > 0
        {
            println!(
                "[db] Nettoyage déduplication au démarrage : {} doublon(s) supprimé(s).",
                removed
            );
        }
        if let Ok(demoted) = db.cleanup_non_matching_offers()
            && demoted > 0
        {
            println!(
                "[db] Nettoyage géographique & métier au démarrage : {} offre(s) rétrogradée(s) (score=20, statut=ignoree).",
                demoted
            );
        }
        if let Ok(repaired) = db.repair_jobillico_urls()
            && repaired > 0
        {
            println!(
                "[db] Réparation des liens Jobillico au démarrage : {} URL(s) corrigée(s).",
                repaired
            );
        }
        Ok(db)
    }

    /// Répare les URLs Jobillico invalides, relatives ou terminant par `#` déjà présentes dans `jobs.db`.
    pub fn repair_jobillico_urls(&self) -> Result<usize, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT rowid, title, company, url FROM jobs WHERE source = 'Jobillico'")?;
        let rows: Vec<(i64, String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let now = Utc::now().to_rfc3339();
        let mut repaired = 0usize;

        for (row_id, title, company, url) in rows {
            let trimmed = url.trim();
            let is_valid_direct = (trimmed
                .starts_with("https://www.jobillico.com/fr/offre-d-emploi/")
                || trimmed.starts_with("https://www.jobillico.com/en/job-offer/")
                || trimmed.starts_with("https://www.jobillico.com/voir-offre/")
                || trimmed.starts_with("https://www.jobillico.com/recherche-emploi?")
                || (trimmed.starts_with("https://")
                    && !trimmed.starts_with("https://www.jobillico.com#")
                    && trimmed != "https://www.jobillico.com"))
                && !trimmed.ends_with('#')
                && !trimmed.to_lowercase().starts_with("javascript:");

            if is_valid_direct {
                continue;
            }

            let fixed = if trimmed.starts_with('/') && !trimmed.starts_with("/#") {
                let clean = trimmed.split('?').next().unwrap_or(trimmed);
                format!("https://www.jobillico.com{}", clean)
            } else {
                crate::collector::build_jobillico_search_url(&title, &company)
            };

            self.conn.execute(
                "UPDATE jobs SET url = ?1, updated_at = ?2 WHERE rowid = ?3",
                params![fixed, now, row_id],
            )?;
            repaired += 1;
        }

        Ok(repaired)
    }

    /// Rétrograde (`score = 20`, `status = 'ignoree'`) les offres déjà enregistrées en base
    /// qui échouent au filtre géographique strict (`is_location_allowed`) ou au filtre hors-sujet.
    pub fn cleanup_non_matching_offers(&self) -> Result<usize, rusqlite::Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT rowid, title, location, description, score, status FROM jobs")?;
        let rows: Vec<(i64, String, String, String, i32, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let now = Utc::now().to_rfc3339();
        let mut count = 0usize;
        for (row_id, title, location, description, score, status) in rows {
            let bad_loc = !crate::collector::is_location_allowed(&location, &title, &description);
            let bad_role = crate::collector::is_off_topic_role(&title, &description);
            if (bad_loc || bad_role) && (score > 20 || status != "ignoree") {
                let reason = if bad_loc {
                    "Écartée automatiquement : hors Grand Montréal / Montérégie ou télétravail non admissible."
                } else {
                    "Écartée automatiquement : poste hors cible cybersécurité / infrastructure / support TI."
                };
                self.conn.execute(
                    "UPDATE jobs SET score = 20, status = 'ignoree', score_reason = ?1, updated_at = ?2 WHERE rowid = ?3",
                    params![reason, now, row_id],
                )?;
                count += 1;
            }
        }

        Ok(count)
    }

    /// Recalcule la clé normalisée `(entreprise, titre, lieu)` pour toutes les lignes de `jobs`,
    /// supprime les doublons (en conservant la meilleure note / plus ancienne) et aligne les `id`.
    pub fn deduplicate_existing(&self) -> Result<usize, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT rowid, id, company, title, location FROM jobs ORDER BY score DESC, rowid ASC",
        )?;
        let rows: Vec<(i64, String, String, String, String)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);

        let mut seen = HashSet::new();
        let mut to_delete = Vec::new();
        let mut to_rekey = Vec::new();

        for (row_id, current_id, company, title, location) in rows {
            let key = compute_job_id(&company, &title, &location);
            if !seen.insert(key.clone()) {
                to_delete.push(row_id);
            } else if current_id != key {
                to_rekey.push((row_id, key));
            }
        }

        for row_id in &to_delete {
            self.conn
                .execute("DELETE FROM jobs WHERE rowid = ?1", params![row_id])?;
        }
        for (row_id, new_key) in to_rekey {
            let _ = self.conn.execute(
                "UPDATE jobs SET id = ?1 WHERE rowid = ?2",
                params![new_key, row_id],
            );
        }

        Ok(to_delete.len())
    }

    pub fn exists(&self, id: &str) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = self
            .conn
            .query_row("SELECT 1 FROM jobs WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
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

    fn row_to_record(row: &rusqlite::Row<'_>) -> Result<JobRecord, rusqlite::Error> {
        Ok(JobRecord {
            row_id: row.get(0)?,
            id: row.get(1)?,
            source: row.get(2)?,
            title: row.get(3)?,
            company: row.get(4)?,
            location: row.get(5)?,
            salary: row.get(6)?,
            published_at: row.get(7)?,
            url: row.get(8)?,
            description: row.get(9)?,
            score: row.get(10)?,
            score_reason: row.get(11)?,
            matched_skills: row.get(12)?,
            missing_skills: row.get(13)?,
            status: row.get(14)?,
            notified: row.get::<_, i32>(15)? != 0,
        })
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<JobRecord>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT rowid, id, source, title, company, location, salary, published_at, url,
                        description, score, score_reason, matched_skills, missing_skills,
                        status, notified
                 FROM jobs WHERE id = ?1",
                params![id],
                Self::row_to_record,
            )
            .optional()
    }

    /// Récupère le détail complet d'une offre par son identifiant numérique SQLite (`rowid`).
    pub fn get_offer_by_id(&self, id: i64) -> Result<Option<JobRecord>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT rowid, id, source, title, company, location, salary, published_at, url,
                        description, score, score_reason, matched_skills, missing_skills,
                        status, notified
                 FROM jobs WHERE rowid = ?1",
                params![id],
                Self::row_to_record,
            )
            .optional()
    }

    /// Retourne les offres validées (`score >= min_score`), triées par score décroissant puis date.
    pub fn get_valid_offers(
        &self,
        min_score: i64,
        limit: usize,
    ) -> Result<Vec<JobRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT rowid, id, source, title, company, location, salary, published_at, url,
                    description, score, score_reason, matched_skills, missing_skills,
                    status, notified
             FROM jobs
             WHERE score >= ?1
             ORDER BY score DESC, discovered_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![min_score, limit as i64], Self::row_to_record)?;
        rows.collect()
    }

    /// Retourne les offres écartées (`score < min_score`), triées par score décroissant puis date.
    pub fn get_rejected_offers(
        &self,
        min_score: i64,
        limit: usize,
    ) -> Result<Vec<JobRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT rowid, id, source, title, company, location, salary, published_at, url,
                    description, score, score_reason, matched_skills, missing_skills,
                    status, notified
             FROM jobs
             WHERE score < ?1
             ORDER BY score DESC, discovered_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![min_score, limit as i64], Self::row_to_record)?;
        rows.collect()
    }

    /// Compte le nombre d'offres validées (`>= min_score`) et écartées (`< min_score`).
    pub fn count_offers_by_threshold(&self, min_score: i64) -> Result<(i64, i64), rusqlite::Error> {
        let valid: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE score >= ?1",
            params![min_score],
            |r| r.get(0),
        )?;
        let rejected: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE score < ?1",
            params![min_score],
            |r| r.get(0),
        )?;
        Ok((valid, rejected))
    }

    /// Enregistre ou met à jour un CV PDF valide dans le registre `cv_registry`.
    pub fn register_cv(
        &self,
        chemin_pdf: &str,
        langue: &str,
        famille_poste: &str,
        mots_cles: &[String],
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let mots_cles_json = serde_json::to_string(mots_cles).unwrap_or_else(|_| "[]".to_string());
        self.conn.execute(
            "INSERT INTO cv_registry (chemin_pdf, langue, famille_poste, mots_cles_json, date_creation)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(chemin_pdf) DO UPDATE SET
                langue = excluded.langue,
                famille_poste = excluded.famille_poste,
                mots_cles_json = excluded.mots_cles_json,
                date_creation = excluded.date_creation",
            params![chemin_pdf, langue, famille_poste, mots_cles_json, now],
        )?;
        Ok(())
    }

    /// Liste les CV enregistrés dans `cv_registry` pour une langue donnée (`fr` ou `en`).
    pub fn list_cvs_by_lang(&self, langue: &str) -> Result<Vec<CvRegistryEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT chemin_pdf, famille_poste, mots_cles_json
             FROM cv_registry
             WHERE langue = ?1
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![langue], |row| {
            let kw_json: String = row.get(2)?;
            let mots_cles: Vec<String> = serde_json::from_str(&kw_json).unwrap_or_default();
            Ok(CvRegistryEntry {
                chemin_pdf: row.get(0)?,
                famille_poste: row.get(1)?,
                mots_cles,
            })
        })?;
        rows.collect()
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
        let avg_score: f64 =
            self.conn
                .query_row("SELECT COALESCE(AVG(score), 0.0) FROM jobs", [], |r| {
                    r.get(0)
                })?;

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
