//! Client HTTP pure-Rust (`reqwest` + `rustls`) pour piloter le worker navigateur isolé
//! `ats_worker` sur la tour RX (`RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN`, `RX_NOVNC_URL`),
//! aligné mot pour mot sur le contrat de `rx-node/ats_worker/worker.py` (commit `6bb23c9`)
//! et `llm_mapper.py`.
//!
//! Règles de sécurité :
//! - L'exemption SSRF sur IP LAN privée s'applique UNIQUEMENT à `RX_ATS_WORKER_URL`
//!   explicitement configuré dans `.env` (`.no_proxy()`, zéro redirection).
//! - `RX_WORKER_TOKEN` est transmis uniquement dans les en-têtes d'authentification
//!   (`Authorization: Bearer ...` + `X-Worker-Token: ...`) et n'est jamais journalisé.
//! - Aucun CAPTCHA n'est résolu ni contourné automatiquement : sur `needs_human_captcha`,
//!   `job_agent` alerte immédiatement l'opérateur sur Telegram avec `RX_NOVNC_URL`
//!   et attend son action explicite (`[✅ CAPTCHA résolu — Reprendre]` / `[⏭️ Ignorer]`).
//! - Aucune soumission finale n'est effectuée sans approbation humaine (`awaiting_submit_approval`).

use crate::cv_validator;
use crate::db::JobRecord;
use crate::pdf_gen::CvData;
use agent_common::{read_workspace_env_var, reload_workspace_env};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WORKER_TIMEOUT_SECS: u64 = 25;
const MAX_SCREENSHOT_BYTES: usize = 8 * 1024 * 1024;
const TARGETED_CV_MIN_BYTES: u64 = 25_000;
const STATIC_CV_MIN_BYTES: u64 = 1_024;

#[derive(Debug, Clone)]
pub struct AtsWorkerConfig {
    pub worker_url: String,
    pub worker_token: String,
    pub novnc_url: String,
}

impl AtsWorkerConfig {
    /// Recharge explicitement `.env` à la racine du workspace (`dotenvy::from_path_override`
    /// + lecture directe résiliente) et charge `RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN`, `RX_NOVNC_URL`.
    pub fn load_from_workspace(workspace_dir: &Path) -> Result<Self, String> {
        let _ = reload_workspace_env(workspace_dir);
        let raw_url = read_workspace_env_var(workspace_dir, "RX_ATS_WORKER_URL")
            .ok_or_else(|| "RX_ATS_WORKER_URL non configuré dans .env".to_string())?;
        let worker_url = raw_url.trim_end_matches('/').to_string();
        let parsed =
            Url::parse(&worker_url).map_err(|_| "RX_ATS_WORKER_URL invalide".to_string())?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err("RX_ATS_WORKER_URL doit utiliser http:// ou https://".to_string());
        }

        let worker_token =
            read_workspace_env_var(workspace_dir, "RX_WORKER_TOKEN").unwrap_or_default();
        let novnc_url =
            read_workspace_env_var(workspace_dir, "RX_NOVNC_URL").unwrap_or_else(|| {
                let host = parsed.host_str().unwrap_or("localhost");
                format!("http://{}:6080/vnc.html", host)
            });

        Ok(Self {
            worker_url,
            worker_token,
            novnc_url,
        })
    }

    pub fn is_configured(workspace_dir: &Path) -> bool {
        Self::load_from_workspace(workspace_dir).is_ok()
    }
}

/// Payload JSON aligné sur `rx-node/ats_worker/worker.py::enqueue_job` :
/// `job_id`, `company`, `role`, `careers_url`, `lang`, `candidate_email`,
/// `profile_data`, `cv_filename`, `cv_base64`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueJobPayload {
    pub job_id: String,
    pub company: String,
    pub role: String,
    pub careers_url: String,
    pub lang: String,
    pub candidate_email: String,
    pub profile_data: Value,
    pub cv_filename: String,
    pub cv_base64: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnqueueJobResponse {
    #[serde(alias = "id")]
    pub job_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AtsJobStatus {
    #[serde(alias = "id")]
    pub job_id: String,
    #[serde(default)]
    pub company: String,
    #[serde(default, alias = "role", alias = "position", alias = "title")]
    pub role_title: String,
    #[serde(default, alias = "careers_url", alias = "url")]
    pub portal_url: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub novnc_url: Option<String>,
    #[serde(default)]
    pub captcha_reason: Option<String>,
    #[serde(default)]
    pub otp_requested_at: Option<f64>,
    #[serde(default)]
    pub otp_domain_hint: Option<String>,
    #[serde(default)]
    pub applied_actions: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub filled_summary: Option<String>,
    #[serde(default)]
    pub filled_fields: Option<Value>,
    #[serde(default)]
    pub screenshot_b64: Option<String>,
    #[serde(default)]
    pub screenshot_url: Option<String>,
    #[serde(default)]
    pub confirmation_text: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl AtsJobStatus {
    /// Résout le `rowid` SQLite de `job_agent/memoire/jobs.db` depuis `job_id` (`job-<rowid>-<ts>`).
    pub fn resolved_offer_row_id(&self) -> Option<i64> {
        let rest = self
            .job_id
            .strip_prefix("job-")
            .or_else(|| self.job_id.strip_prefix("offer-"))?;
        rest.split('-').next()?.parse::<i64>().ok()
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAtsCv {
    pub path: PathBuf,
    pub attachment_filename: String,
    pub source_label: String,
    pub is_targeted_typst: bool,
    pub lang: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ProfileHighlightsMinimal {
    #[serde(default)]
    github_url: String,
    #[serde(default)]
    linkedin_url: String,
    #[serde(default)]
    education_highlight: String,
    #[serde(default)]
    field_experience: String,
    #[serde(default)]
    personal_projects: Vec<String>,
    #[serde(default)]
    target_roles: Vec<String>,
    #[serde(default)]
    availability: String,
}

/// Détecte la langue de l'offre (`"fr"` ou `"en"`) à partir du titre, de la description et de l'URL.
pub fn detect_offer_language(job: &JobRecord) -> &'static str {
    let url_l = job.url.to_lowercase();
    if url_l.contains("/fr-ca")
        || url_l.contains("/ca/fr")
        || url_l.contains("/fr/offre-d-emploi/")
        || url_l.contains("/voir-offre/")
    {
        return "fr";
    }
    if url_l.contains("/en-us")
        || url_l.contains("/en-ca")
        || url_l.contains("/ca/en")
        || url_l.contains("/en/job-offer/")
    {
        return "en";
    }
    let combined = format!("{} {}", job.title, job.description).to_lowercase();
    let fr_hits = [
        "analyste",
        "sécurité",
        "cybersécurité",
        "informatique",
        "poste",
        "équipe",
        "expérience",
        "gestion",
        "soutien",
        "québec",
        "montréal",
    ]
    .iter()
    .filter(|w| combined.contains(**w))
    .count();
    let en_hits = [
        "analyst",
        "security",
        "cybersecurity",
        "engineer",
        "experience",
        "responsibilities",
        "requirements",
        "qualifications",
        "team",
        "support",
    ]
    .iter()
    .filter(|w| combined.contains(**w))
    .count();

    if en_hits > fr_hits + 1 { "en" } else { "fr" }
}

fn sanitize_filename_part(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c
            } else if c.is_whitespace() || matches!(c, '-' | '_') {
                '_'
            } else {
                match c {
                    'à' | 'â' | 'ä' => 'a',
                    'é' | 'è' | 'ê' | 'ë' => 'e',
                    'î' | 'ï' => 'i',
                    'ô' | 'ö' => 'o',
                    'ù' | 'û' | 'ü' => 'u',
                    'ç' => 'c',
                    _ => '_',
                }
            }
        })
        .collect();
    cleaned
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

fn verify_static_pdf(path: &Path) -> Result<u64, String> {
    let meta =
        fs::metadata(path).map_err(|_| format!("CV PDF introuvable : {}", path.display()))?;
    if !meta.is_file() || meta.len() < STATIC_CV_MIN_BYTES {
        return Err(format!(
            "CV PDF invalide ou trop petit ({} octets) : {}",
            meta.len(),
            path.display()
        ));
    }
    let raw =
        fs::read(path).map_err(|_| format!("Lecture CV PDF impossible : {}", path.display()))?;
    if !raw.starts_with(b"%PDF-") {
        return Err(format!(
            "CV PDF invalide (%PDF- absent) : {}",
            path.display()
        ));
    }
    Ok(meta.len())
}

fn find_static_cv_in_folder(workspace_dir: &Path, is_en: bool) -> Option<PathBuf> {
    let cv_dir = workspace_dir.join("spontaneous_mail_agent").join("cv");
    let entries = fs::read_dir(&cv_dir).ok()?;
    let mut matches: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        if !name.ends_with(".pdf") {
            continue;
        }
        let lang_match = if is_en {
            name.contains("_en")
                || name.contains("-en")
                || name.contains(" en")
                || name.contains("english")
        } else {
            name.contains("_fr")
                || name.contains("-fr")
                || name.contains(" fr")
                || name.contains("francais")
                || name.contains("français")
        };
        if lang_match && verify_static_pdf(&p).is_ok() {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            matches.push((mtime, p));
        }
    }
    matches.sort_by_key(|a| std::cmp::Reverse(a.0));
    matches.into_iter().next().map(|(_, p)| p)
}

fn find_validated_targeted_cv_for_offer(
    job_agent_dir: &Path,
    offer_row_id: i64,
    min_targeted_bytes: u64,
) -> Option<PathBuf> {
    let output_dir = job_agent_dir.join("output");
    let entries = fs::read_dir(&output_dir).ok()?;
    let suffix = format!("_{}.pdf", offer_row_id);
    let mut candidates: Vec<(SystemTime, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let low = fname.to_lowercase();
        if low.starts_with("cv_") && low.ends_with(&suffix) {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((mtime, p));
        }
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
    candidates
        .into_iter()
        .map(|(_, path)| path)
        .find(|path| cv_validator::inspect_pdf_file(path, min_targeted_bytes, 2, 80, &[]).is_ok())
}

/// Sélection intelligente du CV pour une offre `job_agent` :
/// 1. Priorité absolue au **CV Typst ciblé généré pour cette offre** (`job_agent/output/CV_*_<row_id>.pdf`)
///    et validé par `cv_validator::inspect_pdf_file` (`%PDF-`, `%%EOF`, <= 2 pages, texte extractible).
/// 2. Si aucun PDF ciblé validé n'existe encore, bascule proprement sur le CV statique correspondant
///    à la langue de l'offre (`SPONTANEOUS_CV_PATH_FR` ou `SPONTANEOUS_CV_PATH_EN`, puis scan de
///    `spontaneous_mail_agent/cv/`, puis `SPONTANEOUS_CV_PATH`).
pub fn resolve_best_cv_for_job_with_overrides(
    workspace_dir: &Path,
    job_agent_dir: &Path,
    job: &JobRecord,
    env_cv_fr: Option<&str>,
    env_cv_en: Option<&str>,
    env_cv_generic: Option<&str>,
    min_targeted_bytes: u64,
) -> Result<ResolvedAtsCv, String> {
    let lang = detect_offer_language(job);
    let is_en = lang == "en";

    // 1. Priorité : CV Typst ciblé généré pour cette offre + validé par cv_validator::inspect_pdf_file
    if let Some(targeted_path) =
        find_validated_targeted_cv_for_offer(job_agent_dir, job.row_id, min_targeted_bytes)
    {
        let fname = targeted_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("CV_Cible.pdf")
            .to_string();
        return Ok(ResolvedAtsCv {
            path: targeted_path,
            attachment_filename: fname,
            source_label: format!("CV Typst ciblé validé (#{})", job.row_id),
            is_targeted_typst: true,
            lang: lang.to_string(),
        });
    }

    // 2. Repli propre : CV statique correspondant à la langue (SPONTANEOUS_CV_PATH_FR / EN)
    let lang_var_name = if is_en {
        "SPONTANEOUS_CV_PATH_EN"
    } else {
        "SPONTANEOUS_CV_PATH_FR"
    };
    let explicit_lang = if is_en { env_cv_en } else { env_cv_fr }
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (resolved_path, source_label) = if let Some(raw_p) = explicit_lang {
        let p = PathBuf::from(raw_p);
        let full = if p.is_absolute() {
            p
        } else {
            workspace_dir.join(p)
        };
        if !full.is_file() {
            return Err(format!(
                "{} pointe vers un fichier introuvable : {}",
                lang_var_name,
                full.display()
            ));
        }
        verify_static_pdf(&full)?;
        (full, format!("CV statique ({})", lang_var_name))
    } else if let Some(found_dir_pdf) = find_static_cv_in_folder(workspace_dir, is_en) {
        (
            found_dir_pdf,
            format!("CV statique auto (cv/ {})", lang.to_uppercase()),
        )
    } else if let Some(raw_gen) = env_cv_generic.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw_gen);
        let full = if p.is_absolute() {
            p
        } else {
            workspace_dir.join(p)
        };
        verify_static_pdf(&full)?;
        (full, "CV statique (SPONTANEOUS_CV_PATH)".to_string())
    } else {
        return Err(format!(
            "Aucun CV Typst ciblé validé pour #{} et aucun CV statique {} trouvé (configure {}).",
            job.row_id,
            lang.to_uppercase(),
            lang_var_name
        ));
    };

    let lang_suffix = if is_en { "EN" } else { "FR" };
    let attachment_filename = match load_cv_master(job_agent_dir) {
        Ok(m) if !m.identite.nom.trim().is_empty() => {
            format!(
                "CV_{}_{}.pdf",
                sanitize_filename_part(&m.identite.nom),
                lang_suffix
            )
        }
        _ => resolved_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("CV_Candidat.pdf")
            .to_string(),
    };

    Ok(ResolvedAtsCv {
        path: resolved_path,
        attachment_filename,
        source_label,
        is_targeted_typst: false,
        lang: lang.to_string(),
    })
}

pub fn resolve_best_cv_for_job(
    workspace_dir: &Path,
    job_agent_dir: &Path,
    job: &JobRecord,
) -> Result<ResolvedAtsCv, String> {
    let _ = reload_workspace_env(workspace_dir);
    let fr = read_workspace_env_var(workspace_dir, "SPONTANEOUS_CV_PATH_FR");
    let en = read_workspace_env_var(workspace_dir, "SPONTANEOUS_CV_PATH_EN");
    let generic = read_workspace_env_var(workspace_dir, "SPONTANEOUS_CV_PATH");
    resolve_best_cv_for_job_with_overrides(
        workspace_dir,
        job_agent_dir,
        job,
        fr.as_deref(),
        en.as_deref(),
        generic.as_deref(),
        TARGETED_CV_MIN_BYTES,
    )
}

fn load_cv_master(job_agent_dir: &Path) -> Result<CvData, String> {
    let path = job_agent_dir.join("contexte").join("cv_master.json");
    let raw = fs::read_to_string(&path)
        .map_err(|_| format!("cv_master.json introuvable : {}", path.display()))?;
    serde_json::from_str::<CvData>(&raw).map_err(|e| format!("cv_master.json invalide : {}", e))
}

fn load_profile_highlights(workspace_dir: &Path) -> Option<ProfileHighlightsMinimal> {
    let path = workspace_dir
        .join("spontaneous_mail_agent")
        .join("profile_highlights.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<ProfileHighlightsMinimal>(&raw).ok()
}

/// Encodeur Base64 standard RFC 4648 (100 % Rust `std`, zéro dépendance supplémentaire).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Décodeur Base64 standard RFC 4648 (ignore espaces/retours ligne, tolère `data:...;base64,`).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let payload = trimmed
        .split_once("base64,")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);

    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };

    let clean: Vec<u8> = payload
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err("longueur Base64 invalide".to_string());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for quad in clean.as_chunks::<4>().0 {
        let v0 = decode_val(quad[0]).ok_or_else(|| "caractère Base64 invalide".to_string())?;
        let v1 = decode_val(quad[1]).ok_or_else(|| "caractère Base64 invalide".to_string())?;
        out.push((v0 << 2) | (v1 >> 4));
        if quad[2] != b'=' {
            let v2 = decode_val(quad[2]).ok_or_else(|| "caractère Base64 invalide".to_string())?;
            out.push((v1 << 4) | (v2 >> 2));
            if quad[3] != b'=' {
                let v3 =
                    decode_val(quad[3]).ok_or_else(|| "caractère Base64 invalide".to_string())?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn build_worker_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(WORKER_TIMEOUT_SECS))
        .redirect(redirect::Policy::none())
        .no_proxy()
        .user_agent("job_agent/1.0")
        .build()
        .map_err(|_| "client HTTP worker ATS impossible".to_string())
}

fn apply_worker_auth(
    req: reqwest::RequestBuilder,
    cfg: &AtsWorkerConfig,
) -> reqwest::RequestBuilder {
    if cfg.worker_token.trim().is_empty() {
        req
    } else {
        req.header(
            "Authorization",
            format!("Bearer {}", cfg.worker_token.trim()),
        )
        .header("X-Worker-Token", cfg.worker_token.trim())
    }
}

fn sanitize_worker_http_err(err: &reqwest::Error) -> String {
    if let Some(st) = err.status() {
        return format!("HTTP {}", st.as_u16());
    }
    if err.is_timeout() {
        return "timeout".to_string();
    }
    if err.is_connect() {
        return "connexion impossible".to_string();
    }
    "erreur réseau".to_string()
}

/// Construit le payload JSON `POST /jobs/enqueue` exactement au format attendu par
/// `rx-node/ats_worker/worker.py` à partir d'une offre scorée de `job_agent` (zéro numéro de téléphone).
pub fn build_enqueue_payload_for_job(
    workspace_dir: &Path,
    job_agent_dir: &Path,
    job: &JobRecord,
    gmail_user: &str,
    cv: &ResolvedAtsCv,
) -> Result<EnqueueJobPayload, String> {
    let email = gmail_user.trim();
    if email.is_empty() || !email.contains('@') {
        return Err("GMAIL_USER manquant ou invalide pour la candidature ATS".to_string());
    }
    let careers_url = job.url.trim();
    if !careers_url.starts_with("http://") && !careers_url.starts_with("https://") {
        return Err(format!(
            "URL d'offre invalide pour #{} {}",
            job.row_id, job.company
        ));
    }

    let pdf_bytes = fs::read(&cv.path)
        .map_err(|_| format!("Impossible de lire le CV PDF : {}", cv.path.display()))?;
    if !pdf_bytes.starts_with(b"%PDF-") {
        return Err(format!(
            "Fichier CV invalide (%PDF- absent) : {}",
            cv.path.display()
        ));
    }

    let (full_name, location, master_summary) = match load_cv_master(job_agent_dir) {
        Ok(m) => (
            m.identite.nom.trim().to_string(),
            m.identite.localisation.trim().to_string(),
            m.resume.trim().to_string(),
        ),
        Err(_) => (String::new(), "Montréal, QC".to_string(), String::new()),
    };

    let mut name_parts = full_name.split_whitespace();
    let first_name = name_parts.next().unwrap_or("").to_string();
    let last_name = name_parts.collect::<Vec<_>>().join(" ");

    let highlights = load_profile_highlights(workspace_dir);
    let github_url = highlights
        .as_ref()
        .map(|h| h.github_url.trim().to_string())
        .unwrap_or_default();
    let linkedin_url = highlights
        .as_ref()
        .map(|h| h.linkedin_url.trim().to_string())
        .unwrap_or_default();

    let summary = if !master_summary.is_empty() {
        master_summary
    } else if let Some(ref h) = highlights {
        format!(
            "{} {}",
            h.education_highlight.trim(),
            h.field_experience.trim()
        )
        .trim()
        .to_string()
    } else {
        String::new()
    };

    let mut profile_data = json!({
        "full_name": full_name,
        "first_name": first_name,
        "last_name": last_name,
        "location": location,
        "github_url": github_url,
        "linkedin_url": linkedin_url,
        "summary": summary,
    });
    if let Some(ref h) = highlights
        && let Some(obj) = profile_data.as_object_mut()
    {
        obj.insert(
            "education_highlight".to_string(),
            json!(h.education_highlight),
        );
        obj.insert("field_experience".to_string(), json!(h.field_experience));
        obj.insert("personal_projects".to_string(), json!(h.personal_projects));
        obj.insert("target_roles".to_string(), json!(h.target_roles));
        obj.insert("availability".to_string(), json!(h.availability));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let job_id = format!("job-{}-{}", job.row_id, ts);

    Ok(EnqueueJobPayload {
        job_id,
        company: job.company.trim().to_string(),
        role: job.title.trim().to_string(),
        careers_url: careers_url.to_string(),
        lang: cv.lang.clone(),
        candidate_email: email.to_string(),
        profile_data,
        cv_filename: cv.attachment_filename.clone(),
        cv_base64: base64_encode(&pdf_bytes),
    })
}

/// Soumet une nouvelle candidature ATS à `POST {RX_ATS_WORKER_URL}/jobs/enqueue`.
pub async fn enqueue_job(
    cfg: &AtsWorkerConfig,
    payload: &EnqueueJobPayload,
) -> Result<EnqueueJobResponse, String> {
    let client = build_worker_http_client()?;
    let url = format!("{}/jobs/enqueue", cfg.worker_url);
    let resp = apply_worker_auth(client.post(&url), cfg)
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            format!(
                "worker ATS /jobs/enqueue ({})",
                sanitize_worker_http_err(&e)
            )
        })?;
    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        let short_err: String = body.chars().take(160).collect();
        return Err(format!(
            "worker ATS /jobs/enqueue refusé (HTTP {} : {})",
            code, short_err
        ));
    }
    resp.json::<EnqueueJobResponse>()
        .await
        .map_err(|_| "réponse JSON /jobs/enqueue illisible".to_string())
}

/// Interroge `GET {RX_ATS_WORKER_URL}/jobs/status` pour récupérer l'état des jobs ATS en cours.
pub async fn fetch_jobs_status(cfg: &AtsWorkerConfig) -> Result<Vec<AtsJobStatus>, String> {
    let client = build_worker_http_client()?;
    let url = format!("{}/jobs/status", cfg.worker_url);
    let resp = apply_worker_auth(client.get(&url), cfg)
        .send()
        .await
        .map_err(|e| format!("worker ATS /jobs/status ({})", sanitize_worker_http_err(&e)))?;
    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(format!("worker ATS /jobs/status refusé (HTTP {})", code));
    }
    let raw: Value = resp
        .json()
        .await
        .map_err(|_| "réponse JSON /jobs/status illisible".to_string())?;
    if raw.is_array() {
        serde_json::from_value(raw).map_err(|_| "tableau jobs /jobs/status illisible".to_string())
    } else if let Some(arr) = raw.get("jobs") {
        serde_json::from_value(arr.clone())
            .map_err(|_| "champ jobs /jobs/status illisible".to_string())
    } else {
        Ok(Vec::new())
    }
}

async fn post_job_action(
    cfg: &AtsWorkerConfig,
    job_id: &str,
    action: &str,
    body: Option<Value>,
) -> Result<String, String> {
    let clean_id = job_id.trim();
    if clean_id.is_empty()
        || !clean_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("identifiant de job ATS invalide".to_string());
    }
    let client = build_worker_http_client()?;
    let url = format!("{}/jobs/{}/{}", cfg.worker_url, clean_id, action);
    let mut req = apply_worker_auth(client.post(&url), cfg);
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await.map_err(|e| {
        format!(
            "worker ATS /jobs/{}/{} ({})",
            clean_id,
            action,
            sanitize_worker_http_err(&e)
        )
    })?;
    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        let err_body = resp.text().await.unwrap_or_default();
        let short_err: String = err_body.chars().take(160).collect();
        return Err(format!(
            "worker ATS /jobs/{}/{} refusé (HTTP {} : {})",
            clean_id, action, code, short_err
        ));
    }
    Ok(format!("HTTP {} OK", code))
}

pub async fn resume_job(cfg: &AtsWorkerConfig, job_id: &str) -> Result<String, String> {
    post_job_action(cfg, job_id, "resume", None).await
}

pub async fn submit_job(cfg: &AtsWorkerConfig, job_id: &str) -> Result<String, String> {
    post_job_action(cfg, job_id, "submit", None).await
}

pub async fn cancel_job(cfg: &AtsWorkerConfig, job_id: &str) -> Result<String, String> {
    post_job_action(cfg, job_id, "cancel", None).await
}

pub async fn send_otp_code(
    cfg: &AtsWorkerConfig,
    job_id: &str,
    code: &str,
) -> Result<String, String> {
    post_job_action(cfg, job_id, "otp", Some(json!({ "code": code.trim() }))).await
}

/// Récupère les octets PNG/JPEG de la capture d'écran du formulaire rempli (via `screenshot_b64`
/// ou via `GET {RX_ATS_WORKER_URL}/jobs/{id}/screenshot`).
pub async fn fetch_job_screenshot_bytes(
    cfg: &AtsWorkerConfig,
    job: &AtsJobStatus,
) -> Option<Vec<u8>> {
    if let Some(ref b64) = job.screenshot_b64
        && let Ok(bytes) = base64_decode(b64)
        && bytes.len() > 64
        && bytes.len() <= MAX_SCREENSHOT_BYTES
    {
        return Some(bytes);
    }

    let endpoint = match job.screenshot_url.as_deref().map(str::trim) {
        Some(rel) if rel.starts_with('/') => format!("{}{}", cfg.worker_url, rel),
        Some(full) if full.starts_with(&cfg.worker_url) => full.to_string(),
        _ => format!("{}/jobs/{}/screenshot", cfg.worker_url, job.job_id.trim()),
    };

    let client = build_worker_http_client().ok()?;
    let resp = apply_worker_auth(client.get(&endpoint), cfg)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if bytes.len() > 64 && bytes.len() <= MAX_SCREENSHOT_BYTES {
        Some(bytes.to_vec())
    } else {
        None
    }
}

/// Formate l'alerte prioritaire Telegram lorsqu'un CAPTCHA bloque une candidature ATS.
pub fn format_captcha_alert(job: &AtsJobStatus, default_novnc_url: &str) -> String {
    let company = if job.company.trim().is_empty() {
        "Entreprise inconnue"
    } else {
        job.company.trim()
    };
    let role = if job.role_title.trim().is_empty() {
        "Poste cybersécurité"
    } else {
        job.role_title.trim()
    };
    let novnc = job
        .novnc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_novnc_url);

    let base = format!(
        "🚨 Wake up, we need help! Un CAPTCHA bloque la candidature chez {} ({}). La fenêtre reste ouverte ici : {} — je continue les autres offres à côté.",
        company, role, novnc
    );
    if let Some(ref reason) = job.captcha_reason
        && !reason.trim().is_empty()
    {
        format!("{}\n• Détail : {}", base, reason.trim())
    } else {
        base
    }
}

/// Formate l'alerte Telegram si aucun code OTP n'a pu être extrait via IMAP après le délai (~90 s).
pub fn format_otp_timeout_alert(job: &AtsJobStatus, default_novnc_url: &str) -> String {
    let company = if job.company.trim().is_empty() {
        "Entreprise"
    } else {
        job.company.trim()
    };
    let role = if job.role_title.trim().is_empty() {
        "Poste"
    } else {
        job.role_title.trim()
    };
    let novnc = job
        .novnc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_novnc_url);
    let hint = job
        .otp_domain_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("non précisé");

    format!(
        "⏳ Code OTP introuvable via IMAP après ~90 s pour {} ({}).\n\
         • Domaine attendu : {}\n\
         • Job ID : {}\n\
         • Ouvre noVNC pour saisir le code manuellement : {}",
        company, role, hint, job.job_id, novnc
    )
}

fn format_warnings_block(warnings: &[String]) -> String {
    let cleaned: Vec<String> = warnings
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .take(5)
        .map(|w| format!("  - {}", w))
        .collect();
    if cleaned.is_empty() {
        String::new()
    } else {
        format!("\n\n⚠️ Avertissements worker :\n{}", cleaned.join("\n"))
    }
}

/// Formate le récapitulatif des champs remplis + `warnings` éventuels de `worker.py` (commit `6bb23c9`)
/// pour validation humaine avant soumission finale.
pub fn format_submit_approval_summary(job: &AtsJobStatus) -> String {
    let company = if job.company.trim().is_empty() {
        "Entreprise"
    } else {
        job.company.trim()
    };
    let role = if job.role_title.trim().is_empty() {
        "Poste cybersécurité"
    } else {
        job.role_title.trim()
    };

    let mut fields_lines = Vec::new();
    if let Some(ref summary) = job.filled_summary
        && !summary.trim().is_empty()
    {
        fields_lines.push(summary.trim().to_string());
    }
    if let Some(Value::Object(map)) = &job.filled_fields {
        for (k, v) in map.iter().take(10) {
            let val_str = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            fields_lines.push(format!("• {} : {}", k, val_str));
        }
    }
    if fields_lines.is_empty() && !job.applied_actions.is_empty() {
        for act in job
            .applied_actions
            .iter()
            .filter(|a| !a.starts_with("skipped:"))
            .take(8)
        {
            fields_lines.push(format!("• {}", act));
        }
    }
    let fields_block = if fields_lines.is_empty() {
        "• Formulaire pré-rempli prêt pour soumission (vérifie la capture ci-jointe).".to_string()
    } else {
        fields_lines.join("\n")
    };

    let warnings_block = format_warnings_block(&job.warnings);

    let mut msg = format!(
        "📝 Formulaire ATS prêt — Approbation avant soumission\n\n\
         • Entreprise : {}\n\
         • Poste : {}\n\
         • Offre : {}\n\
         • Job ID : {}\n\n\
         Champs remplis :\n{}{}",
        company, role, job.portal_url, job.job_id, fields_block, warnings_block
    );
    // Plafonne la légende Telegram `sendPhoto` (limite API Telegram = 1024 caractères)
    if msg.chars().count() > 960 {
        msg = msg.chars().take(955).collect::<String>();
        msg.push('…');
    }
    msg
}

/// Formate le message d'échec ATS incluant les éventuels `warnings` retournés par `worker.py`.
pub fn format_failed_alert(job: &AtsJobStatus, hms: &str) -> String {
    let err_txt = job
        .error
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("erreur inconnue");
    let warnings_block = format_warnings_block(&job.warnings);
    format!(
        "⚠️ Échec worker ATS pour {} ({})\n• Job ID : {}\n• Cause : {}{}\n🕒 {}",
        job.company, job.role_title, job.job_id, err_txt, warnings_block, hms
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_offer(row_id: i64, title: &str, url: &str) -> JobRecord {
        JobRecord {
            row_id,
            id: format!("offer_{}", row_id),
            source: "Jobillico".to_string(),
            title: title.to_string(),
            company: "Desjardins".to_string(),
            location: "Montréal, QC".to_string(),
            salary: "78 000 $".to_string(),
            published_at: "2026-12-18".to_string(),
            url: url.to_string(),
            description: "Poste analyste SOC cybersécurité à Montréal, QC.".to_string(),
            score: 91,
            score_reason: "Alignement fort".to_string(),
            matched_skills: "SOC, SIEM, Active Directory".to_string(),
            missing_skills: String::new(),
            status: "nouvelle".to_string(),
            notified: false,
        }
    }

    /// Construit un PDF 1 page minimal et structurellement valide pour `cv_validator::inspect_pdf_file`.
    fn build_valid_minimal_pdf(text: &str) -> Vec<u8> {
        let stream = format!("BT /F1 12 Tf 72 720 Td ({}) Tj ET", text);
        let pdf = format!(
            "%PDF-1.4\n\
             1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
             2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
             3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >> endobj\n\
             4 0 obj << /Length {} >> stream\n{}\nendstream endobj\n\
             5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n\
             %%EOF\n",
            stream.len(),
            stream
        );
        pdf.into_bytes()
    }

    #[test]
    fn targeted_typst_cv_validated_by_inspect_pdf_takes_priority_over_static_fallback() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_ws = env::temp_dir().join(format!("job_agent_ats_cv_test_{}", nanos));
        let ja_dir = tmp_ws.join("job_agent");
        let out_dir = ja_dir.join("output");
        let ctx_dir = ja_dir.join("contexte");
        let static_dir = tmp_ws.join("spontaneous_mail_agent").join("cv");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&ctx_dir).unwrap();
        fs::create_dir_all(&static_dir).unwrap();

        fs::write(
            ctx_dir.join("cv_master.json"),
            r#"{"langue":"fr","identite":{"nom":"Alex Martin","titre":"Analyste","localisation":"Montréal, QC"},"resume":"Etudiant cybersecurite."}"#,
        )
        .unwrap();

        // CV Typst ciblé valide pour l'offre #53
        let targeted_pdf = build_valid_minimal_pdf(
            "Alex Martin - Analyste SOC Junior - Competences Active Directory SIEM Entra ID PowerShell Securite TI Polytechnique Montreal",
        );
        let targeted_path = out_dir.join("CV_Alex_Martin_53.pdf");
        fs::write(&targeted_path, &targeted_pdf).unwrap();

        // CV Typst corrompu pour l'offre #55 (sans %%EOF ni texte) -> doit être rejeté au profit du repli statique
        let corrupt_path = out_dir.join("CV_Alex_Martin_55.pdf");
        fs::write(&corrupt_path, b"%PDF-1.4 broken truncated").unwrap();

        // CV statiques FR et EN
        let static_fr_bytes = [b"%PDF-1.7\nSTATIC-FR".as_slice(), &vec![b'F'; 1500]].concat();
        let static_en_bytes = [b"%PDF-1.7\nSTATIC-EN".as_slice(), &vec![b'E'; 1500]].concat();
        let static_fr = static_dir.join("CV_Alex_FR.pdf");
        let static_en = static_dir.join("CV_Alex_EN.pdf");
        fs::write(&static_fr, &static_fr_bytes).unwrap();
        fs::write(&static_en, &static_en_bytes).unwrap();

        // 1. Offre #53 -> choisit en priorité le CV Typst ciblé validé
        let offer_53 = sample_offer(
            53,
            "Analyste SOC Junior",
            "https://desjardins.wd3.myworkdayjobs.com/fr-CA/job/53",
        );
        let cv_53 = resolve_best_cv_for_job_with_overrides(
            &tmp_ws,
            &ja_dir,
            &offer_53,
            Some(&static_fr.to_string_lossy()),
            Some(&static_en.to_string_lossy()),
            None,
            200,
        )
        .expect("cv 53");
        assert!(cv_53.is_targeted_typst);
        assert_eq!(cv_53.path, targeted_path);

        // 2. Offre #54 en anglais sans CV ciblé -> repli propre sur SPONTANEOUS_CV_PATH_EN
        let mut offer_54 = sample_offer(
            54,
            "Junior Security Analyst",
            "https://boards.greenhouse.io/acme/jobs/54",
        );
        offer_54.description =
            "Responsibilities: monitor SIEM alerts, incident response, security analyst role."
                .into();
        let cv_54 = resolve_best_cv_for_job_with_overrides(
            &tmp_ws,
            &ja_dir,
            &offer_54,
            Some(&static_fr.to_string_lossy()),
            Some(&static_en.to_string_lossy()),
            None,
            200,
        )
        .expect("cv 54");
        assert!(!cv_54.is_targeted_typst);
        assert_eq!(cv_54.lang, "en");
        assert_eq!(cv_54.path, static_en);

        // 3. Offre #55 en français avec CV ciblé corrompu -> repli propre sur SPONTANEOUS_CV_PATH_FR
        let offer_55 = sample_offer(
            55,
            "Analyste Cybersécurité",
            "https://www.jobillico.com/fr/offre-d-emploi/desjardins/55",
        );
        let cv_55 = resolve_best_cv_for_job_with_overrides(
            &tmp_ws,
            &ja_dir,
            &offer_55,
            Some(&static_fr.to_string_lossy()),
            Some(&static_en.to_string_lossy()),
            None,
            200,
        )
        .expect("cv 55");
        assert!(!cv_55.is_targeted_typst);
        assert_eq!(cv_55.lang, "fr");
        assert_eq!(cv_55.path, static_fr);

        // Vérifie la construction du payload enqueue
        let payload = build_enqueue_payload_for_job(
            &tmp_ws,
            &ja_dir,
            &offer_53,
            "candidat@example.com",
            &cv_53,
        )
        .expect("enqueue payload");
        assert!(payload.job_id.starts_with("job-53-"));
        assert_eq!(payload.candidate_email, "candidat@example.com");
        assert_eq!(payload.profile_data["full_name"], "Alex Martin");
        assert!(payload.profile_data.get("phone").is_none());
        assert_eq!(base64_decode(&payload.cv_base64).unwrap(), targeted_pdf);

        let _ = fs::remove_dir_all(&tmp_ws);
    }

    #[test]
    fn captcha_alert_formats_exact_wake_up_message_with_novnc_url() {
        let job = AtsJobStatus {
            job_id: "job-53-1700000".to_string(),
            company: "Desjardins".to_string(),
            role_title: "Analyste SOC junior".to_string(),
            portal_url: "https://desjardins.wd3.myworkdayjobs.com/job/53".to_string(),
            status: "needs_human_captcha".to_string(),
            novnc_url: None,
            captcha_reason: None,
            otp_requested_at: None,
            otp_domain_hint: None,
            applied_actions: Vec::new(),
            warnings: Vec::new(),
            filled_summary: None,
            filled_fields: None,
            screenshot_b64: None,
            screenshot_url: None,
            confirmation_text: None,
            error: None,
        };
        assert_eq!(job.resolved_offer_row_id(), Some(53));
        let alert = format_captcha_alert(&job, "http://192.0.2.50:6080/vnc.html");
        assert_eq!(
            alert,
            "🚨 Wake up, we need help! Un CAPTCHA bloque la candidature chez Desjardins (Analyste SOC junior). La fenêtre reste ouverte ici : http://192.0.2.50:6080/vnc.html — je continue les autres offres à côté."
        );
    }

    #[test]
    fn submit_approval_and_failed_alerts_include_worker_warnings() {
        let job = AtsJobStatus {
            job_id: "job-77-1700000".to_string(),
            company: "Coveo".to_string(),
            role_title: "Security Analyst".to_string(),
            portal_url: "https://boards.greenhouse.io/coveo/jobs/77".to_string(),
            status: "awaiting_submit_approval".to_string(),
            novnc_url: None,
            captcha_reason: None,
            otp_requested_at: None,
            otp_domain_hint: None,
            applied_actions: vec![
                "fill:#email".to_string(),
                "skipped:hidden:#phone_trap".to_string(),
            ],
            warnings: vec!["skipped:hidden:#phone_trap".to_string()],
            filled_summary: None,
            filled_fields: None,
            screenshot_b64: None,
            screenshot_url: None,
            confirmation_text: None,
            error: Some("Submit button disabled".to_string()),
        };

        let approval = format_submit_approval_summary(&job);
        assert!(approval.contains("fill:#email"));
        assert!(approval.contains("⚠️ Avertissements worker"));
        assert!(approval.contains("skipped:hidden:#phone_trap"));

        let failed = format_failed_alert(&job, "12:00:00");
        assert!(failed.contains("Submit button disabled"));
        assert!(failed.contains("⚠️ Avertissements worker"));
        assert!(failed.contains("skipped:hidden:#phone_trap"));
    }

    #[tokio::test]
    async fn needs_otp_relay_posts_extracted_code_to_worker_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"ok\":true}\n ";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let cfg = AtsWorkerConfig {
            worker_url: format!("http://{}", addr),
            worker_token: "test-local-token".to_string(),
            novnc_url: "http://192.0.2.50:6080/vnc.html".to_string(),
        };

        // Simule l'extraction OTP via agent_common puis le relais vers POST /jobs/{id}/otp
        let code = agent_common::extract_ats_otp_code(
            "noreply@myworkday.com",
            "Verification code — Desjardins",
            "Your verification code is 482917",
            false,
            Some("desjardins.wd3.myworkdayjobs.com"),
        )
        .expect("otp extracted");
        assert_eq!(code, "482917");

        let res = send_otp_code(&cfg, "job-53-999", &code).await;
        assert!(res.is_ok(), "relais OTP doit réussir : {:?}", res);

        let received = server.await.unwrap();
        assert!(received.starts_with("POST /jobs/job-53-999/otp HTTP/1.1"));
        assert!(
            received.contains("authorization: Bearer test-local-token")
                || received.contains("Authorization: Bearer test-local-token")
        );
        assert!(received.contains(r#"{"code":"482917"}"#));
    }
}
