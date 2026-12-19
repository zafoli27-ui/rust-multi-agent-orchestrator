//! Persistance SQLite locale dans `job_agent/memoire/jobs.db`
//! pour la déduplication stricte des offres, le suivi des statuts et le registre `cv_registry`.

use chrono::Utc;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Statut verrouillé par défaut pour toute candidature préparée (aucun envoi externe sans confirmation Telegram).
pub const STATUS_DRAFT: &str = "brouillon";
/// Statut d'une candidature validée en mode auto avec canal `draft_only` (dossier prêt localement).
pub const STATUS_AUTO_READY: &str = "pret_auto";
/// Statut d'une candidature validée en mode auto avec canal `email_only` (prête/soumise canal courriel).
pub const STATUS_AUTO_EMAIL: &str = "pret_envoi_email";
/// Statut d'une candidature validée en mode auto avec canal `all` (prête tous canaux autorisés).
pub const STATUS_AUTO_ALL: &str = "pret_envoi_tous_canaux";
/// Statut d'une offre envoyée au worker navigateur ATS (`rx-node/ats_worker`).
pub const STATUS_ATS_ENQUEUED: &str = "ats_enqueued";
/// Statut d'une offre effectivement soumise sur un portail ATS après approbation humaine.
pub const STATUS_ATS_SUBMITTED: &str = "ats_submitted";
/// Statut d'une offre dont la tentative ATS a échoué (réessayable ou à traiter manuellement).
pub const STATUS_ATS_FAILED: &str = "ats_failed";

pub const SETTING_AUTO_APPLY_ENABLED: &str = "auto_apply_enabled";
pub const SETTING_AUTO_APPLY_MIN_SCORE: &str = "auto_apply_min_score";
pub const SETTING_AUTO_APPLY_DAILY_LIMIT: &str = "auto_apply_daily_limit";
pub const SETTING_ENABLED_CHANNELS: &str = "enabled_channels";

pub const DEFAULT_AUTO_APPLY_ENABLED: bool = false;
pub const DEFAULT_AUTO_APPLY_MIN_SCORE: i32 = 75;
pub const DEFAULT_AUTO_APPLY_DAILY_LIMIT: i32 = 10;
pub const MIN_DAILY_LIMIT: i32 = 1;
pub const MAX_DAILY_LIMIT: i32 = 50;

/// Canaux autorisés pour le mode auto-postulation persisté dans `agent_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnabledChannels {
    DraftOnly,
    EmailOnly,
    All,
}

impl EnabledChannels {
    pub fn as_str(self) -> &'static str {
        match self {
            EnabledChannels::DraftOnly => "draft_only",
            EnabledChannels::EmailOnly => "email_only",
            EnabledChannels::All => "all",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_lowercase().as_str() {
            "email_only" => EnabledChannels::EmailOnly,
            "all" => EnabledChannels::All,
            _ => EnabledChannels::DraftOnly,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EnabledChannels::DraftOnly => "draft_only (dossier prêt sans envoi externe)",
            EnabledChannels::EmailOnly => "email_only (canal courriel autorisé)",
            EnabledChannels::All => "all (tous canaux autorisés)",
        }
    }

    pub fn next(self) -> Self {
        match self {
            EnabledChannels::DraftOnly => EnabledChannels::EmailOnly,
            EnabledChannels::EmailOnly => EnabledChannels::All,
            EnabledChannels::All => EnabledChannels::DraftOnly,
        }
    }
}

/// Configuration persistante de `job_agent` stockée dans la table SQLite `agent_settings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSettings {
    pub auto_apply_enabled: bool,
    pub auto_apply_min_score: i32,
    pub auto_apply_daily_limit: i32,
    pub enabled_channels: EnabledChannels,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            auto_apply_enabled: DEFAULT_AUTO_APPLY_ENABLED,
            auto_apply_min_score: DEFAULT_AUTO_APPLY_MIN_SCORE,
            auto_apply_daily_limit: DEFAULT_AUTO_APPLY_DAILY_LIMIT,
            enabled_channels: EnabledChannels::DraftOnly,
        }
    }
}

/// Décision déterministe du moteur d'auto-postulation après validation `cv_validator` + PDF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoApplyDecision {
    Proceed {
        target_status: &'static str,
        channel_label: &'static str,
    },
    HoldDraft {
        reason: &'static str,
    },
}

/// Évalue si une candidature validée passe en statut auto (`Proceed`) ou reste en brouillon
/// (`HoldDraft`) selon `AgentSettings`, le score de compatibilité, le compteur journalier SQLite
/// et le résultat de la validation déterministe (`cv_validator` + inspection PDF).
pub fn evaluate_auto_apply_decision(
    settings: &AgentSettings,
    offer_score: i32,
    used_today: i32,
    validation_ok: bool,
) -> AutoApplyDecision {
    if !validation_ok {
        return AutoApplyDecision::HoldDraft {
            reason: "validation déterministe (cv_validator / PDF) échouée",
        };
    }
    if !settings.auto_apply_enabled {
        return AutoApplyDecision::HoldDraft {
            reason: "Auto-Postulation OFF (attente approbation manuelle sur Telegram)",
        };
    }
    if offer_score < settings.auto_apply_min_score {
        return AutoApplyDecision::HoldDraft {
            reason: "score inférieur au seuil minimum d'auto-postulation",
        };
    }
    if used_today >= settings.auto_apply_daily_limit {
        return AutoApplyDecision::HoldDraft {
            reason: "plafond quotidien d'auto-postulation atteint",
        };
    }

    match settings.enabled_channels {
        EnabledChannels::DraftOnly => AutoApplyDecision::Proceed {
            target_status: STATUS_AUTO_READY,
            channel_label: "draft_only (prêt localement)",
        },
        EnabledChannels::EmailOnly => AutoApplyDecision::Proceed {
            target_status: STATUS_AUTO_EMAIL,
            channel_label: "email_only (prêt envoi courriel)",
        },
        EnabledChannels::All => AutoApplyDecision::Proceed {
            target_status: STATUS_AUTO_ALL,
            channel_label: "all (prêt tous canaux)",
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalSubmissionGate {
    Allowed,
    BlockedNotDraft,
    BlockedMissingTelegramConfirmation,
}

/// Verrouille toute soumission externe : exige une candidature au statut `brouillon` (`draft`)
/// ET une confirmation explicite reçue sur Telegram (human-in-the-loop).
pub fn check_external_submission_gate(
    status: &str,
    explicit_telegram_confirmation: bool,
) -> ExternalSubmissionGate {
    if status != STATUS_DRAFT {
        return ExternalSubmissionGate::BlockedNotDraft;
    }
    if !explicit_telegram_confirmation {
        return ExternalSubmissionGate::BlockedMissingTelegramConfirmation;
    }
    ExternalSubmissionGate::Allowed
}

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
    pub template_hash: String,
}

#[derive(Debug, Default)]
pub struct DbStats {
    pub total: i64,
    pub nouvelles: i64,
    pub sauvegardees: i64,
    pub en_preparation: i64,
    pub auto_traitees: i64,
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

/// Vérifie qu'une URL d'offre enregistrée dans `jobs.db` correspond bien à une fiche d'offre
/// ou un formulaire de candidature direct (rejette les pages de recherche génériques, racines
/// de portail carrières sans poste précis, liens `#` ou `javascript:`).
pub fn is_direct_apply_job_url(url: &str) -> bool {
    let trimmed = url.trim();
    if (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
        || trimmed.ends_with('#')
    {
        return false;
    }
    let low = trimmed.to_lowercase();
    if low.starts_with("javascript:") {
        return false;
    }

    // Rejette explicitement les URLs de résultats de recherche / portails génériques sans offre précise
    const GENERIC_SEARCH_MARKERS: &[&str] = &[
        "/recherche-emploi?",
        "/search-results",
        "/job-search",
        "/careers/search",
        "/carrieres/recherche",
        "/ca/fr/home",
        "/ca/en/home",
    ];
    if GENERIC_SEARCH_MARKERS.iter().any(|m| low.contains(m)) {
        return false;
    }

    // Extrait le chemin après le schéma + hôte
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or("");
    let Some((_host, path_and_query)) = after_scheme.split_once('/') else {
        return false;
    };
    let path_only = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');
    if path_only.is_empty() {
        return false;
    }

    // Rejette les pages carrières racines génériques (`/careers`, `/carrieres`, `/jobs`, `/ca/fr`, `/en-us/career`)
    let path_lower = path_only.to_lowercase();
    !matches!(
        path_lower.as_str(),
        "careers"
            | "carrieres"
            | "career"
            | "carriere"
            | "jobs"
            | "emplois"
            | "ca/fr"
            | "ca/en"
            | "canada/en-ca/careers"
            | "canada/fr-ca/carrieres"
            | "en-us/career"
            | "fr-ca/carrieres"
    )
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
                date_creation TEXT NOT NULL,
                template_hash TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_cv_registry_langue ON cv_registry(langue);

            CREATE TABLE IF NOT EXISTS agent_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                value_type TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auto_apply_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT NOT NULL,
                applied_date TEXT NOT NULL,
                channel TEXT NOT NULL,
                status TEXT NOT NULL,
                cv_filename TEXT NOT NULL,
                letter_filename TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_auto_apply_log_date ON auto_apply_log(applied_date);",
        )?;

        let db = Self { conn, db_path };
        db.ensure_cv_registry_template_hash_column()?;
        db.seed_default_settings()?;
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

    /// Migration idempotente pour les bases existantes : ajoute `template_hash` à `cv_registry`
    /// afin d'invalider automatiquement les anciens CV compilés avant une mise à jour de gabarit.
    fn ensure_cv_registry_template_hash_column(&self) -> Result<(), rusqlite::Error> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(cv_registry)")?;
        let has_col = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == "template_hash");
        drop(stmt);
        if !has_col {
            self.conn.execute(
                "ALTER TABLE cv_registry ADD COLUMN template_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        Ok(())
    }

    /// Enregistre ou met à jour un CV PDF valide dans le registre `cv_registry` avec son `template_hash`.
    pub fn register_cv(
        &self,
        chemin_pdf: &str,
        langue: &str,
        famille_poste: &str,
        mots_cles: &[String],
        template_hash: &str,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let mots_cles_json = serde_json::to_string(mots_cles).unwrap_or_else(|_| "[]".to_string());
        self.conn.execute(
            "INSERT INTO cv_registry (chemin_pdf, langue, famille_poste, mots_cles_json, date_creation, template_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(chemin_pdf) DO UPDATE SET
                langue = excluded.langue,
                famille_poste = excluded.famille_poste,
                mots_cles_json = excluded.mots_cles_json,
                date_creation = excluded.date_creation,
                template_hash = excluded.template_hash",
            params![
                chemin_pdf,
                langue,
                famille_poste,
                mots_cles_json,
                now,
                template_hash
            ],
        )?;
        Ok(())
    }

    /// Liste les CV enregistrés dans `cv_registry` pour une langue donnée (`fr` ou `en`).
    pub fn list_cvs_by_lang(&self, langue: &str) -> Result<Vec<CvRegistryEntry>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(
            "SELECT chemin_pdf, famille_poste, mots_cles_json, COALESCE(template_hash, '')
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
                template_hash: row.get(3)?,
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
            "SELECT COUNT(*) FROM jobs WHERE status IN ('brouillon', 'en_preparation')",
            [],
            |r| r.get(0),
        )?;
        let auto_traitees: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE status IN ('pret_auto', 'pret_envoi_email', 'pret_envoi_tous_canaux', 'soumise_auto', 'ats_submitted')",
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
            auto_traitees,
            ignorees,
            avg_score,
        })
    }

    /// Initialise les valeurs par défaut sûres dans `agent_settings` si absentes.
    fn seed_default_settings(&self) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let defaults = [
            (
                SETTING_AUTO_APPLY_ENABLED,
                if DEFAULT_AUTO_APPLY_ENABLED {
                    "true"
                } else {
                    "false"
                }
                .to_string(),
                "bool",
            ),
            (
                SETTING_AUTO_APPLY_MIN_SCORE,
                DEFAULT_AUTO_APPLY_MIN_SCORE.to_string(),
                "int",
            ),
            (
                SETTING_AUTO_APPLY_DAILY_LIMIT,
                DEFAULT_AUTO_APPLY_DAILY_LIMIT.to_string(),
                "int",
            ),
            (
                SETTING_ENABLED_CHANNELS,
                EnabledChannels::DraftOnly.as_str().to_string(),
                "string",
            ),
        ];
        for (key, value, value_type) in defaults {
            self.conn.execute(
                "INSERT OR IGNORE INTO agent_settings (key, value, value_type, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![key, value, value_type, now],
            )?;
        }
        Ok(())
    }

    /// Enregistre ou met à jour une option typée dans `agent_settings`.
    pub fn set_setting(
        &self,
        key: &str,
        value: &str,
        value_type: &str,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO agent_settings (key, value, value_type, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                value_type = excluded.value_type,
                updated_at = excluded.updated_at",
            params![key, value, value_type, now],
        )?;
        Ok(())
    }

    fn get_setting_raw(&self, key: &str) -> Result<Option<String>, rusqlite::Error> {
        self.conn
            .query_row(
                "SELECT value FROM agent_settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
    }

    /// Charge la configuration typée complète depuis `agent_settings` (avec repli sur les valeurs par défaut sûres).
    pub fn get_agent_settings(&self) -> Result<AgentSettings, rusqlite::Error> {
        let auto_apply_enabled = self
            .get_setting_raw(SETTING_AUTO_APPLY_ENABLED)?
            .map(|v| matches!(v.trim().to_lowercase().as_str(), "true" | "1" | "on"))
            .unwrap_or(DEFAULT_AUTO_APPLY_ENABLED);

        let auto_apply_min_score = self
            .get_setting_raw(SETTING_AUTO_APPLY_MIN_SCORE)?
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(0, 100))
            .unwrap_or(DEFAULT_AUTO_APPLY_MIN_SCORE);

        let auto_apply_daily_limit = self
            .get_setting_raw(SETTING_AUTO_APPLY_DAILY_LIMIT)?
            .and_then(|v| v.trim().parse::<i32>().ok())
            .map(|v| v.clamp(MIN_DAILY_LIMIT, MAX_DAILY_LIMIT))
            .unwrap_or(DEFAULT_AUTO_APPLY_DAILY_LIMIT);

        let enabled_channels = self
            .get_setting_raw(SETTING_ENABLED_CHANNELS)?
            .map(|v| EnabledChannels::from_str_lossy(&v))
            .unwrap_or(EnabledChannels::DraftOnly);

        Ok(AgentSettings {
            auto_apply_enabled,
            auto_apply_min_score,
            auto_apply_daily_limit,
            enabled_channels,
        })
    }

    pub fn set_auto_apply_enabled(&self, enabled: bool) -> Result<AgentSettings, rusqlite::Error> {
        self.set_setting(
            SETTING_AUTO_APPLY_ENABLED,
            if enabled { "true" } else { "false" },
            "bool",
        )?;
        self.get_agent_settings()
    }

    pub fn set_auto_apply_min_score(&self, score: i32) -> Result<AgentSettings, rusqlite::Error> {
        let clamped = score.clamp(0, 100);
        self.set_setting(SETTING_AUTO_APPLY_MIN_SCORE, &clamped.to_string(), "int")?;
        self.get_agent_settings()
    }

    pub fn adjust_auto_apply_min_score(
        &self,
        delta: i32,
    ) -> Result<AgentSettings, rusqlite::Error> {
        let current = self.get_agent_settings()?;
        self.set_auto_apply_min_score(current.auto_apply_min_score + delta)
    }

    pub fn set_auto_apply_daily_limit(&self, limit: i32) -> Result<AgentSettings, rusqlite::Error> {
        let clamped = limit.clamp(MIN_DAILY_LIMIT, MAX_DAILY_LIMIT);
        self.set_setting(SETTING_AUTO_APPLY_DAILY_LIMIT, &clamped.to_string(), "int")?;
        self.get_agent_settings()
    }

    pub fn adjust_auto_apply_daily_limit(
        &self,
        delta: i32,
    ) -> Result<AgentSettings, rusqlite::Error> {
        let current = self.get_agent_settings()?;
        self.set_auto_apply_daily_limit(current.auto_apply_daily_limit + delta)
    }

    pub fn set_enabled_channels(
        &self,
        channels: EnabledChannels,
    ) -> Result<AgentSettings, rusqlite::Error> {
        self.set_setting(SETTING_ENABLED_CHANNELS, channels.as_str(), "string")?;
        self.get_agent_settings()
    }

    pub fn cycle_enabled_channels(&self) -> Result<AgentSettings, rusqlite::Error> {
        let current = self.get_agent_settings()?;
        self.set_enabled_channels(current.enabled_channels.next())
    }

    /// Retourne le nombre de candidatures traitées automatiquement pour une date `YYYY-MM-DD`.
    pub fn count_auto_applies_on_date(&self, date_ymd: &str) -> Result<i32, rusqlite::Error> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM auto_apply_log WHERE applied_date = ?1",
            params![date_ymd],
            |r| r.get(0),
        )?;
        Ok(count as i32)
    }

    /// Journalise une candidature traitée en mode automatique dans `auto_apply_log`.
    pub fn record_auto_apply(
        &self,
        job_id: &str,
        date_ymd: &str,
        channel: &str,
        status: &str,
        cv_filename: &str,
        letter_filename: &str,
    ) -> Result<(), rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO auto_apply_log (job_id, applied_date, channel, status, cv_filename, letter_filename, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                job_id,
                date_ymd,
                channel,
                status,
                cv_filename,
                letter_filename,
                now
            ],
        )?;
        Ok(())
    }

    /// Verrouille une candidature préparée au statut `brouillon` (`draft`).
    pub fn mark_draft(&self, id: &str) -> Result<bool, rusqlite::Error> {
        self.update_status(id, STATUS_DRAFT)
    }

    /// Met à jour le statut d'une offre par son `rowid` numérique SQLite.
    #[allow(dead_code)]
    pub fn update_status_by_row_id(
        &self,
        row_id: i64,
        status: &str,
    ) -> Result<bool, rusqlite::Error> {
        let now = Utc::now().to_rfc3339();
        let rows = self.conn.execute(
            "UPDATE jobs SET status = ?1, updated_at = ?2 WHERE rowid = ?3",
            params![status, now, row_id],
        )?;
        Ok(rows > 0)
    }

    #[allow(dead_code)]
    pub fn mark_ats_enqueued(&self, row_id: i64) -> Result<bool, rusqlite::Error> {
        self.update_status_by_row_id(row_id, STATUS_ATS_ENQUEUED)
    }

    #[allow(dead_code)]
    pub fn mark_ats_submitted(&self, row_id: i64) -> Result<bool, rusqlite::Error> {
        self.update_status_by_row_id(row_id, STATUS_ATS_SUBMITTED)
    }

    #[allow(dead_code)]
    pub fn mark_ats_failed(&self, row_id: i64) -> Result<bool, rusqlite::Error> {
        self.update_status_by_row_id(row_id, STATUS_ATS_FAILED)
    }

    /// Met à jour le statut d'une offre par `rowid` directement sur disque (avec `busy_timeout`),
    /// utilisé par les tâches de fond asynchrones (`tick_ats_worker_monitor` / `/apply_portals`)
    /// sans bloquer la boucle Telegram ni relancer les migrations de démarrage.
    pub fn update_status_by_row_id_on_disk(
        job_agent_dir: &Path,
        row_id: i64,
        status: &str,
    ) -> Result<bool, rusqlite::Error> {
        let db_path = job_agent_dir.join("memoire").join("jobs.db");
        let conn = Connection::open(&db_path)?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        let now = Utc::now().to_rfc3339();
        let rows = conn.execute(
            "UPDATE jobs SET status = ?1, updated_at = ?2 WHERE rowid = ?3",
            params![status, now, row_id],
        )?;
        Ok(rows > 0)
    }

    /// Sélectionne exclusivement les meilleures offres déjà scorées par `job_agent`
    /// (`score >= min_score`, non ignorées et non déjà en file/soumises ATS) ayant une vraie
    /// URL d'offre/candidature directe (exclut les pages de recherche génériques), triées par
    /// score décroissant puis date de découverte.
    pub fn list_best_ats_candidates(
        &self,
        min_score: i32,
        limit: usize,
    ) -> Result<Vec<JobRecord>, rusqlite::Error> {
        let fetch_cap = (limit.max(1) * 6).clamp(24, 200) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT rowid, id, source, title, company, location, salary, published_at, url,
                    description, score, score_reason, matched_skills, missing_skills,
                    status, notified
             FROM jobs
             WHERE score >= ?1
               AND status NOT IN ('ignoree', 'ats_enqueued', 'ats_submitted', 'soumise_auto')
             ORDER BY score DESC, discovered_at DESC
             LIMIT ?2",
        )?;
        let rows: Vec<JobRecord> = stmt
            .query_map(params![min_score, fetch_cap], Self::row_to_record)?
            .filter_map(Result::ok)
            .filter(|job| is_direct_apply_job_url(&job.url))
            .take(limit)
            .collect();
        Ok(rows)
    }

    /// Crée une sauvegarde cohérente de `jobs.db` vers `dest_path` (hors dépôt recommandé).
    pub fn backup_to_path(&self, dest_path: &Path) -> Result<u64, String> {
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Impossible de créer le dossier backup : {}", e))?;
        }
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(FULL);");
        fs::copy(&self.db_path, dest_path).map_err(|e| {
            format!(
                "Échec sauvegarde SQLite vers {} : {}",
                dest_path.display(),
                e
            )
        })
    }

    /// Restaure une sauvegarde `backup_path` vers `<target_dir>/memoire/jobs.db` et ouvre la base.
    pub fn restore_from_backup(backup_path: &Path, target_dir: &Path) -> Result<Self, String> {
        if !backup_path.is_file() {
            return Err(format!(
                "Fichier de sauvegarde introuvable : {}",
                backup_path.display()
            ));
        }
        let memoire_dir = target_dir.join("memoire");
        fs::create_dir_all(&memoire_dir)
            .map_err(|e| format!("Impossible de créer memoire/ : {}", e))?;
        let dest = memoire_dir.join("jobs.db");
        fs::copy(backup_path, &dest).map_err(|e| format!("Échec restauration SQLite : {}", e))?;
        Self::open(target_dir).map_err(|e| format!("Impossible d'ouvrir la base restaurée : {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_workspace(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge valide")
            .as_nanos();
        let dir = env::temp_dir().join(format!("job_agent_db_test_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).expect("création temp dir");
        dir
    }

    fn sample_job(id: &str, company: &str, title: &str, location: &str, score: i32) -> JobRecord {
        JobRecord {
            row_id: 0,
            id: id.to_string(),
            source: "TestFeed".to_string(),
            title: title.to_string(),
            company: company.to_string(),
            location: location.to_string(),
            salary: "75 000 $".to_string(),
            published_at: "2026-12-09".to_string(),
            url: "https://example.invalid/job/1".to_string(),
            description: "Poste analyste cybersécurité SOC Active Directory à Longueuil, QC."
                .to_string(),
            score,
            score_reason: "Bon alignement sécurité TI".to_string(),
            matched_skills: "Active Directory, SOC".to_string(),
            missing_skills: String::new(),
            status: "nouvelle".to_string(),
            notified: false,
        }
    }

    #[test]
    fn sqlite_deduplication_collapses_normalized_duplicates() {
        let dir = temp_workspace("dedup");
        let db = JobDb::open(&dir).expect("ouverture db temp");

        // Même offre avec variantes de casse / parenthèses `(TI)` / préfixe `Emplacement`
        let id1 = compute_job_id("NordSecure", "Analyste sécurité (TI)", "Longueuil, QC");
        let id2 = compute_job_id(
            "nordsecure",
            "Analyste sécurité",
            "Emplacement Longueuil, QC",
        );
        assert_eq!(id1, id2);

        // Insertion directe avec 2 clés distinctes artificielles pour tester deduplicate_existing()
        let j1 = sample_job(
            "raw_dup_1",
            "NordSecure",
            "Analyste sécurité (TI)",
            "Longueuil, QC",
            86,
        );
        let j2 = sample_job(
            "raw_dup_2",
            "NORDSECURE",
            "Analyste sécurité",
            "Emplacement Longueuil, QC",
            72,
        );
        db.insert(&j1).expect("insert 1");
        db.insert(&j2).expect("insert 2");

        let removed = db.deduplicate_existing().expect("dedup");
        assert_eq!(removed, 1);

        let stats = db.get_stats().expect("stats");
        assert_eq!(stats.total, 1);
        let surviving = db.get_by_id(&id1).expect("query").expect("offre conservée");
        assert_eq!(surviving.score, 86);

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_backup_and_restore_preserves_records_and_draft_lock() {
        let src_dir = temp_workspace("backup_src");
        let dst_dir = temp_workspace("backup_dst");
        let backup_file = env::temp_dir().join(format!(
            "jobs_backup_{}.db",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let db = JobDb::open(&src_dir).expect("ouverture src db");
        let job_id = compute_job_id("NordSecure", "Analyste SOC", "Montréal, QC");
        let job = sample_job(&job_id, "NordSecure", "Analyste SOC", "Montréal, QC", 88);
        db.insert(&job).expect("insert");
        assert!(db.mark_draft(&job_id).expect("mark_draft"));

        // Vérification du verrouillage brouillon (aucun envoi externe sans confirmation Telegram)
        let saved = db.get_by_id(&job_id).expect("get").expect("existe");
        assert_eq!(saved.status, STATUS_DRAFT);
        assert_eq!(
            check_external_submission_gate(&saved.status, false),
            ExternalSubmissionGate::BlockedMissingTelegramConfirmation
        );
        assert_eq!(
            check_external_submission_gate(&saved.status, true),
            ExternalSubmissionGate::Allowed
        );
        assert_eq!(
            check_external_submission_gate("nouvelle", true),
            ExternalSubmissionGate::BlockedNotDraft
        );

        // Sauvegarde vers fichier temporaire puis restauration dans un nouveau dossier
        let copied_bytes = db.backup_to_path(&backup_file).expect("backup");
        assert!(copied_bytes > 0);
        drop(db);

        let restored = JobDb::restore_from_backup(&backup_file, &dst_dir).expect("restore");
        let restored_job = restored
            .get_by_id(&job_id)
            .expect("query restored")
            .expect("offre restaurée");
        assert_eq!(restored_job.title, "Analyste SOC");
        assert_eq!(restored_job.status, STATUS_DRAFT);
        assert_eq!(restored_job.score, 88);

        drop(restored);
        let _ = fs::remove_file(&backup_file);
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn agent_settings_defaults_persist_and_reload_across_reopen() {
        let dir = temp_workspace("agent_settings");
        {
            let db = JobDb::open(&dir).expect("ouverture db");
            let defaults = db.get_agent_settings().expect("lecture défauts");
            assert_eq!(defaults, AgentSettings::default());
            assert!(!defaults.auto_apply_enabled);
            assert_eq!(defaults.auto_apply_min_score, 75);
            assert_eq!(defaults.auto_apply_daily_limit, 10);
            assert_eq!(defaults.enabled_channels, EnabledChannels::DraftOnly);

            // Bascule ON, ajustement seuil (+5 -> 80, puis -5 -> 75, puis +5 -> 80), limite et canal
            let s = db.set_auto_apply_enabled(true).expect("toggle on");
            assert!(s.auto_apply_enabled);
            let s = db.adjust_auto_apply_min_score(10).expect("+10");
            assert_eq!(s.auto_apply_min_score, 85);
            let s = db.adjust_auto_apply_min_score(-5).expect("-5");
            assert_eq!(s.auto_apply_min_score, 80);
            let s = db.adjust_auto_apply_daily_limit(-7).expect("-7");
            assert_eq!(s.auto_apply_daily_limit, 3);
            let s = db.cycle_enabled_channels().expect("cycle email_only");
            assert_eq!(s.enabled_channels, EnabledChannels::EmailOnly);
        }

        // Réouverture depuis disque : toutes les options doivent être persistées
        let reopened = JobDb::open(&dir).expect("réouverture db");
        let loaded = reopened.get_agent_settings().expect("lecture persistée");
        assert!(loaded.auto_apply_enabled);
        assert_eq!(loaded.auto_apply_min_score, 80);
        assert_eq!(loaded.auto_apply_daily_limit, 3);
        assert_eq!(loaded.enabled_channels, EnabledChannels::EmailOnly);

        // Vérifie le bornage strict (0..=100 et 1..=50) et le cycle complet des canaux
        assert_eq!(
            reopened
                .set_auto_apply_min_score(150)
                .unwrap()
                .auto_apply_min_score,
            100
        );
        assert_eq!(
            reopened
                .set_auto_apply_min_score(-20)
                .unwrap()
                .auto_apply_min_score,
            0
        );
        assert_eq!(
            reopened
                .set_auto_apply_daily_limit(0)
                .unwrap()
                .auto_apply_daily_limit,
            MIN_DAILY_LIMIT
        );
        assert_eq!(
            reopened.cycle_enabled_channels().unwrap().enabled_channels,
            EnabledChannels::All
        );
        assert_eq!(
            reopened.cycle_enabled_channels().unwrap().enabled_channels,
            EnabledChannels::DraftOnly
        );

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_apply_decision_enforces_toggle_threshold_daily_limit_and_validation() {
        let dir = temp_workspace("auto_apply_gate");
        let db = JobDb::open(&dir).expect("ouverture db");
        let today = "2026-12-14";

        // 1. Mode OFF par défaut -> HoldDraft même avec score 95 et validation OK
        let settings_off = db.get_agent_settings().unwrap();
        assert!(matches!(
            evaluate_auto_apply_decision(&settings_off, 95, 0, true),
            AutoApplyDecision::HoldDraft { .. }
        ));

        // 2. Mode ON, seuil 80, limite 2/jour, canal email_only
        db.set_auto_apply_enabled(true).unwrap();
        db.set_auto_apply_min_score(80).unwrap();
        db.set_auto_apply_daily_limit(2).unwrap();
        let settings_on = db.set_enabled_channels(EnabledChannels::EmailOnly).unwrap();

        // Validation déterministe échouée -> TOUJOURS bloqué en brouillon
        assert!(matches!(
            evaluate_auto_apply_decision(&settings_on, 95, 0, false),
            AutoApplyDecision::HoldDraft { .. }
        ));

        // Score sous le seuil (79 < 80) -> bloqué en brouillon
        assert!(matches!(
            evaluate_auto_apply_decision(&settings_on, 79, 0, true),
            AutoApplyDecision::HoldDraft { .. }
        ));

        // Score >= 80 et quota 0/2 -> Proceed en pret_envoi_email
        assert_eq!(
            evaluate_auto_apply_decision(&settings_on, 85, 0, true),
            AutoApplyDecision::Proceed {
                target_status: STATUS_AUTO_EMAIL,
                channel_label: "email_only (prêt envoi courriel)"
            }
        );

        // Enregistre 2 candidatures auto aujourd'hui dans SQLite -> quota atteint (2/2)
        db.record_auto_apply(
            "job_1",
            today,
            "email_only",
            STATUS_AUTO_EMAIL,
            "CV_Test_1.pdf",
            "Lettre_Test_1.pdf",
        )
        .unwrap();
        db.record_auto_apply(
            "job_2",
            today,
            "email_only",
            STATUS_AUTO_EMAIL,
            "CV_Test_2.pdf",
            "Lettre_Test_2.pdf",
        )
        .unwrap();
        let used = db.count_auto_applies_on_date(today).unwrap();
        assert_eq!(used, 2);
        assert_eq!(db.count_auto_applies_on_date("2026-12-15").unwrap(), 0);

        // 3e offre du jour -> bloquée par le plafond quotidien
        assert!(matches!(
            evaluate_auto_apply_decision(&settings_on, 92, used, true),
            AutoApplyDecision::HoldDraft { .. }
        ));

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_best_ats_candidates_selects_only_direct_scored_offers_and_tracks_ats_states() {
        let dir = temp_workspace("ats_candidates");
        let db = JobDb::open(&dir).expect("ouverture db temp");

        // 1. Meilleure offre directe (score 94) -> doit sortir en premier
        let mut j_best = sample_job(
            "direct_1",
            "Desjardins",
            "Analyste SOC Junior",
            "Montréal, QC",
            94,
        );
        j_best.url = "https://desjardins.wd3.myworkdayjobs.com/fr-CA/Desjardins/job/SOC-123".into();
        db.insert(&j_best).unwrap();

        // 2. Page carrières générique (score 98 mais PAS une offre directe) -> doit être écartée
        let mut j_generic = sample_job(
            "generic_portal",
            "Bell Canada",
            "Sécurité TI",
            "Montréal, QC",
            98,
        );
        j_generic.url = "https://jobs.bell.ca/ca/fr".into();
        db.insert(&j_generic).unwrap();

        // 3. URL de recherche Jobillico générique -> doit être écartée
        let mut j_search = sample_job(
            "search_page",
            "CGI",
            "Analyste Cybersécurité",
            "Montréal, QC",
            91,
        );
        j_search.url = "https://www.jobillico.com/recherche-emploi?skwd=cyber".into();
        db.insert(&j_search).unwrap();

        // 4. Deuxième vraie offre directe (score 82) -> doit sortir en second
        let mut j_second = sample_job(
            "direct_2",
            "NordSecure",
            "Analyste IAM",
            "Longueuil, QC",
            82,
        );
        j_second.url =
            "https://www.jobillico.com/fr/offre-d-emploi/nordsecure/analyste-iam/999".into();
        db.insert(&j_second).unwrap();

        // 5. Offre sous le seuil (score 60) -> exclue
        let mut j_low = sample_job("low_1", "PetiteTI", "Support", "Laval, QC", 60);
        j_low.url = "https://boards.greenhouse.io/petiteti/jobs/1".into();
        db.insert(&j_low).unwrap();

        let candidates = db.list_best_ats_candidates(70, 5).unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].company, "Desjardins");
        assert_eq!(candidates[1].company, "NordSecure");

        // Transitions SQLite ats_enqueued -> ats_submitted / ats_failed
        let r0 = candidates[0].row_id;
        let r1 = candidates[1].row_id;
        assert!(db.mark_ats_enqueued(r0).unwrap());
        assert_eq!(
            db.get_offer_by_id(r0).unwrap().unwrap().status,
            STATUS_ATS_ENQUEUED
        );
        // Une fois ats_enqueued, ne ressort plus dans list_best_ats_candidates
        let remaining = db.list_best_ats_candidates(70, 5).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].row_id, r1);

        assert!(db.mark_ats_submitted(r0).unwrap());
        assert_eq!(
            db.get_offer_by_id(r0).unwrap().unwrap().status,
            STATUS_ATS_SUBMITTED
        );
        assert!(db.mark_ats_failed(r1).unwrap());
        assert_eq!(
            db.get_offer_by_id(r1).unwrap().unwrap().status,
            STATUS_ATS_FAILED
        );

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
