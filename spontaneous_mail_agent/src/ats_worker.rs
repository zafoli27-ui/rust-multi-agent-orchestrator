//! Client HTTP pure-Rust (`reqwest` + `rustls`) pour piloter le worker navigateur isolé
//! `ats_worker` sur la tour RX (`RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN`, `RX_NOVNC_URL`),
//! aligné sur le contrat exact de `rx-node/ats_worker/worker.py` et `llm_mapper.py`.
//!
//! Règles de sécurité :
//! - L'exemption SSRF sur IP LAN privée s'applique UNIQUEMENT à `RX_ATS_WORKER_URL`
//!   explicitement configuré dans `.env` (`.no_proxy()`, zéro redirection).
//! - `RX_WORKER_TOKEN` est envoyé uniquement dans les en-têtes d'authentification
//!   (`Authorization: Bearer ...` + `X-Worker-Token: ...`) et n'est jamais journalisé.
//! - Aucun CAPTCHA n'est résolu ni contourné automatiquement : sur `needs_human_captcha`,
//!   l'agent alerte immédiatement l'opérateur sur Telegram avec le lien `RX_NOVNC_URL`
//!   et attend son action explicite (`[✅ CAPTCHA résolu — Reprendre]` / `[⏭️ Ignorer]`).
//! - Aucune soumission finale n'est effectuée sans approbation humaine (`awaiting_submit_approval`).

use crate::db::Prospect;
use crate::discovery::{read_env_key_from_file, resolve_workspace_env_path};
use crate::drafting::{load_candidate_master, load_profile_highlights};
use crate::mail::ResolvedCvAttachment;
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WORKER_TIMEOUT_SECS: u64 = 25;
const MAX_SCREENSHOT_BYTES: usize = 8 * 1024 * 1024;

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
        let env_path = resolve_workspace_env_path(workspace_dir);
        if let Some(ref p) = env_path {
            let _ = dotenvy::from_path_override(p);
        }

        let read_var = |key: &str| -> Option<String> {
            let from_file = env_path
                .as_deref()
                .and_then(|p| read_env_key_from_file(p, key));
            let from_env = env::var(key)
                .ok()
                .map(|v| {
                    v.trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim()
                        .to_string()
                })
                .filter(|v| !v.is_empty());
            from_file.or(from_env)
        };

        let raw_url = read_var("RX_ATS_WORKER_URL")
            .ok_or_else(|| "RX_ATS_WORKER_URL non configuré dans .env".to_string())?;
        let worker_url = raw_url.trim_end_matches('/').to_string();
        let parsed =
            Url::parse(&worker_url).map_err(|_| "RX_ATS_WORKER_URL invalide".to_string())?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err("RX_ATS_WORKER_URL doit utiliser http:// ou https://".to_string());
        }

        let worker_token = read_var("RX_WORKER_TOKEN").unwrap_or_default();
        let novnc_url = read_var("RX_NOVNC_URL").unwrap_or_else(|| {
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
    pub prospect_id: Option<i64>,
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
    pub otp_domain_hint: Option<String>,
    #[serde(default)]
    pub applied_actions: Vec<String>,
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
    /// Résout le `prospect_id` SQLite (depuis le champ dédié ou depuis `job_id` au format `portal-<id>-...`).
    pub fn resolved_prospect_id(&self) -> Option<i64> {
        if let Some(pid) = self.prospect_id {
            return Some(pid);
        }
        let rest = self.job_id.strip_prefix("portal-")?;
        rest.split('-').next()?.parse::<i64>().ok()
    }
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

/// Décodeur Base64 standard RFC 4648 (ignore les espaces/retours ligne, tolère `data:...;base64,`).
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
        .user_agent("spontaneous_mail_agent/1.0")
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
/// `rx-node/ats_worker/worker.py` (`job_id`, `company`, `role`, `careers_url`, `lang`,
/// `candidate_email`, `profile_data`, `cv_filename`, `cv_base64`) avec `GMAIL_USER` et le
/// CV FR ou EN validé (zéro numéro de téléphone).
pub fn build_enqueue_payload(
    workspace_dir: &Path,
    prospect: &Prospect,
    gmail_user: &str,
    cv: &ResolvedCvAttachment,
) -> Result<EnqueueJobPayload, String> {
    let email = gmail_user.trim();
    if email.is_empty() || !email.contains('@') {
        return Err("GMAIL_USER manquant ou invalide pour la candidature ATS".to_string());
    }
    let careers_url = prospect.careers_url.trim();
    if !careers_url.starts_with("http://") && !careers_url.starts_with("https://") {
        return Err(format!(
            "URL portail carrières invalide pour #{} {}",
            prospect.id, prospect.company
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

    let (full_name, location, master_summary) = match load_candidate_master(workspace_dir) {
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

    let role = if !prospect.company_context.trim().is_empty() {
        prospect
            .company_context
            .split(['—', '|', '-'])
            .next()
            .map(str::trim)
            .filter(|s| s.len() >= 4 && s.len() <= 90)
            .unwrap_or(&prospect.sector)
            .to_string()
    } else if !prospect.sector.trim().is_empty() {
        prospect.sector.trim().to_string()
    } else {
        "Junior Cybersecurity Analyst".to_string()
    };

    let lang = if prospect.language.eq_ignore_ascii_case("en") {
        "en".to_string()
    } else {
        "fr".to_string()
    };

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let job_id = format!("portal-{}-{}", prospect.id, ts);

    Ok(EnqueueJobPayload {
        job_id,
        company: prospect.company.clone(),
        role,
        careers_url: careers_url.to_string(),
        lang,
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
        "🚨 Wake up, we need help! Un CAPTCHA bloque la candidature chez {} ({}). La fenêtre reste ouverte ici : {} — je continue de chercher et remplir les autres offres à côté pendant que tu arrives.",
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

/// Formate le récapitulatif des champs remplis pour validation humaine avant soumission finale.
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
        for (k, v) in map.iter().take(12) {
            let val_str = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            fields_lines.push(format!("• {} : {}", k, val_str));
        }
    }
    if fields_lines.is_empty() && !job.applied_actions.is_empty() {
        for act in job.applied_actions.iter().take(10) {
            fields_lines.push(format!("• {}", act));
        }
    }
    let fields_block = if fields_lines.is_empty() {
        "• Formulaire pré-rempli prêt pour soumission (vérifie la capture ci-jointe).".to_string()
    } else {
        fields_lines.join("\n")
    };

    let mut msg = format!(
        "📝 Formulaire ATS prêt — Approbation avant soumission\n\n\
         • Entreprise : {}\n\
         • Poste : {}\n\
         • Portail : {}\n\
         • Job ID : {}\n\n\
         Champs remplis :\n{}",
        company, role, job.portal_url, job.job_id, fields_block
    );
    // Plafonne la légende Telegram `sendPhoto` (limite API Telegram = 1024 caractères)
    if msg.chars().count() > 960 {
        msg = msg.chars().take(955).collect::<String>();
        msg.push('…');
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::resolve_cv_attachment_with_overrides;

    #[test]
    fn base64_roundtrip_preserves_binary_pdf_and_png_bytes() {
        let sample = b"%PDF-1.7\n\x00\xFF\x89PNG\r\n\x1a\nhello-ats-worker";
        let enc = base64_encode(sample);
        let dec = base64_decode(&enc).expect("decode base64");
        assert_eq!(dec, sample);
        let dec_prefixed =
            base64_decode(&format!("data:image/png;base64,{}", enc)).expect("decode data url");
        assert_eq!(dec_prefixed, sample);
    }

    #[test]
    fn enqueue_payload_uses_gmail_user_and_language_specific_cv() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_ws = env::temp_dir().join(format!("spontaneous_ats_payload_test_{}", nanos));
        let cv_dir = tmp_ws.join("spontaneous_mail_agent").join("cv");
        let ctx_dir = tmp_ws.join("job_agent").join("contexte");
        fs::create_dir_all(&cv_dir).unwrap();
        fs::create_dir_all(&ctx_dir).unwrap();

        let pdf_fr = [b"%PDF-1.7\nFR-CV".as_slice(), &vec![b'A'; 1500]].concat();
        let pdf_en = [b"%PDF-1.7\nEN-CV".as_slice(), &vec![b'B'; 1500]].concat();
        let fr_path = cv_dir.join("CV_Candidat_FR.pdf");
        let en_path = cv_dir.join("CV_Candidat_EN.pdf");
        fs::write(&fr_path, &pdf_fr).unwrap();
        fs::write(&en_path, &pdf_en).unwrap();
        fs::write(
            ctx_dir.join("cv_master.json"),
            r#"{"identite":{"nom":"Alex Martin","localisation":"Montréal, QC","courriel":"old@example.com"}}"#,
        )
        .unwrap();

        let prospect_en = Prospect {
            id: 42,
            company: "MegaAir".to_string(),
            domain: "megaair.myworkdayjobs.com".to_string(),
            email: String::new(),
            sector: "Aviation / Cybersécurité".to_string(),
            language: "en".to_string(),
            source: "hunt".to_string(),
            status: "portal_only".to_string(),
            subject: String::new(),
            body: String::new(),
            careers_url: "https://megaair.myworkdayjobs.com/en-US/External/job/SOC-Analyst"
                .to_string(),
            company_context: "Junior SOC Analyst — Montreal".to_string(),
            recruiter_name: String::new(),
            source_url: String::new(),
            created_at: String::new(),
            sent_at: None,
        };

        let cv_en = resolve_cv_attachment_with_overrides(
            &tmp_ws,
            &prospect_en.language,
            Some(&fr_path.to_string_lossy()),
            Some(&en_path.to_string_lossy()),
            None,
        )
        .expect("cv en");

        let payload =
            build_enqueue_payload(&tmp_ws, &prospect_en, "candidat.test@example.com", &cv_en)
                .expect("payload enqueue");

        assert!(payload.job_id.starts_with("portal-42-"));
        assert_eq!(payload.candidate_email, "candidat.test@example.com");
        assert_eq!(payload.profile_data["full_name"], "Alex Martin");
        assert_eq!(payload.profile_data["first_name"], "Alex");
        assert_eq!(payload.profile_data["last_name"], "Martin");
        assert_eq!(payload.lang, "en");
        assert_eq!(payload.role, "Junior SOC Analyst");
        assert_eq!(payload.cv_filename, "CV_Candidat_EN.pdf");
        let decoded_pdf = base64_decode(&payload.cv_base64).expect("decode pdf b64");
        assert_eq!(decoded_pdf, pdf_en);

        // Vérifie également le cas FR
        let mut prospect_fr = prospect_en.clone();
        prospect_fr.language = "fr".to_string();
        let cv_fr = resolve_cv_attachment_with_overrides(
            &tmp_ws,
            &prospect_fr.language,
            Some(&fr_path.to_string_lossy()),
            Some(&en_path.to_string_lossy()),
            None,
        )
        .expect("cv fr");
        let payload_fr =
            build_enqueue_payload(&tmp_ws, &prospect_fr, "candidat.test@example.com", &cv_fr)
                .expect("payload fr");
        assert_eq!(payload_fr.cv_filename, "CV_Candidat_FR.pdf");
        assert_eq!(base64_decode(&payload_fr.cv_base64).unwrap(), pdf_fr);

        let _ = fs::remove_dir_all(&tmp_ws);
    }

    #[test]
    fn captcha_alert_formats_exact_wake_up_message_with_novnc_url() {
        let job = AtsJobStatus {
            job_id: "portal-12-1700000".to_string(),
            prospect_id: None,
            company: "Desjardins".to_string(),
            role_title: "Analyste SOC junior".to_string(),
            portal_url: "https://desjardins.wd3.myworkdayjobs.com/job/123".to_string(),
            status: "needs_human_captcha".to_string(),
            novnc_url: None,
            captcha_reason: None,
            otp_domain_hint: None,
            applied_actions: Vec::new(),
            filled_summary: None,
            filled_fields: None,
            screenshot_b64: None,
            screenshot_url: None,
            confirmation_text: None,
            error: None,
        };
        assert_eq!(job.resolved_prospect_id(), Some(12));
        let alert = format_captcha_alert(&job, "http://192.168.1.50:6080/vnc.html");
        assert_eq!(
            alert,
            "🚨 Wake up, we need help! Un CAPTCHA bloque la candidature chez Desjardins (Analyste SOC junior). La fenêtre reste ouverte ici : http://192.168.1.50:6080/vnc.html — je continue de chercher et remplir les autres offres à côté pendant que tu arrives."
        );
    }
}
