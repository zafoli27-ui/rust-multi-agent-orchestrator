//! # job_agent
//!
//! Agent 100 % Rust de veille d'offres d'emploi, de scoring par IA et d'aide à la
//! candidature sur Telegram pour le workspace `C:\Agents` (Phase 1 : contexte, mots-clés,
//! mémoire SQLite, collecte publique Québec/Canada et alertes Telegram interactives).
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_JOB_TOKEN` *(repli sur `TELEGRAM_BOT_TOKEN`)* : jeton du bot Telegram `job_agent`.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique (`i64`) unique du chat autorisé.
//! - `TELEGRAM_USER_ID` *(optionnel, recommandé)* : identifiant numérique (`i64`) de l'utilisateur autorisé (`from.id`).
//! - `OLLAMA_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud primaire Ollama (ex. tour RX 7900 XT).
//! - `OLLAMA_MODEL` *(optionnel, défaut `qwen4-agent:stable`)* : modèle primaire Ollama.
//! - `OLLAMA_FALLBACK_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud de repli local (ROG).
//! - `OLLAMA_FALLBACK_MODEL` *(optionnel, défaut `huihui_ai/qwen3-abliterated:8b`)* : modèle de repli local.
//! - `OLLAMA_NUM_CTX` *(optionnel, défaut `16384`)* et `OLLAMA_TIMEOUT_SECS` *(optionnel, défaut `300`)*.
//! - `JOB_LLM_PROVIDER` *(optionnel, `ollama` ou `gemini`)* + `GEMINI_API_KEY` / `GEMINI_MODEL`.
//! - `ADZUNA_APP_ID` / `ADZUNA_APP_KEY` *(optionnels)* : API Adzuna Canada.
//! - `JOB_MIN_SCORE` *(optionnel, défaut `70`)* et `JOB_MAX_ALERTS` *(optionnel, défaut `10`)*.
//! - `RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN`, `RX_NOVNC_URL` *(optionnels)* : worker navigateur isolé `ats_worker` sur la tour RX.
//! - `GMAIL_USER`, `GMAIL_APP_PASSWORD` *(optionnels)* : adresse de candidature ATS et relais IMAP lecture seule (`rustls`) des codes OTP.
//! - `SPONTANEOUS_CV_PATH_FR`, `SPONTANEOUS_CV_PATH_EN` *(optionnels)* : CV statiques de repli si aucun CV Typst ciblé validé n'existe encore.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` (`TELEGRAM_CHAT_ID`) et `from.id` (`TELEGRAM_USER_ID` si configuré).
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens et URLs Telegram).
//! - Anti-prompt-injection : tout texte d'offre externe est sanitisé et isolé comme donnée non fiable.
//! - Aucune soumission externe sans validation explicite ; aucun contournement de CAPTCHA.

mod ats_worker;
mod collector;
mod context;
mod cv_validator;
mod db;
mod llm;
mod pdf_gen;

use ats_worker::AtsWorkerConfig;
use chrono::{Local, Timelike};
use context::CandidateContext;
use db::{JobDb, JobRecord};
use reqwest::{Client, multipart};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const OFFER_GEN_DEBOUNCE_SECS: u64 = 10;
const ATS_WORKER_POLL_INTERVAL_SECS: u64 = 10;
const DEFAULT_APPLY_PORTALS_COUNT: usize = 3;
const OTP_RELAY_ATTEMPTS: usize = 6;
const OTP_RELAY_INTERVAL_SECS: u64 = 15;

/// Verrou anti-double-clic par `offer_id` : empêche deux générations PDF simultanées
/// (`Mutex<HashSet<i64>>`) ainsi qu'un doublon immédiat issu d'un clic répété dans la file Telegram.
struct OfferGenerationRegistry {
    in_flight: Mutex<HashSet<i64>>,
    last_completed: Mutex<HashMap<i64, Instant>>,
}

impl OfferGenerationRegistry {
    fn new() -> Self {
        Self {
            in_flight: Mutex::new(HashSet::new()),
            last_completed: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        &'static self,
        offer_id: i64,
        debounce: Duration,
    ) -> Option<OfferGenerationGuard> {
        let mut active = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if active.contains(&offer_id) {
            return None;
        }
        if !debounce.is_zero() {
            let recent = self
                .last_completed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ts) = recent.get(&offer_id)
                && ts.elapsed() < debounce
            {
                return None;
            }
        }
        active.insert(offer_id);
        Some(OfferGenerationGuard {
            registry: self,
            offer_id,
            record_completion: !debounce.is_zero(),
        })
    }
}

struct OfferGenerationGuard {
    registry: &'static OfferGenerationRegistry,
    offer_id: i64,
    record_completion: bool,
}

impl Drop for OfferGenerationGuard {
    fn drop(&mut self) {
        if self.record_completion {
            let mut recent = self
                .registry
                .last_completed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            recent.insert(self.offer_id, Instant::now());
        }
        let mut active = self
            .registry
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        active.remove(&self.offer_id);
    }
}

fn offer_gen_registry() -> &'static OfferGenerationRegistry {
    static REGISTRY: OnceLock<OfferGenerationRegistry> = OnceLock::new();
    REGISTRY.get_or_init(OfferGenerationRegistry::new)
}

struct ScanSummary {
    collected: usize,
    new_inserted: usize,
    notified: usize,
    auto_processed: usize,
}

fn load_env_files() {
    let ws = agent_common::resolve_workspace_dir();
    let _ = agent_common::reload_workspace_env(&ws);
}

fn get_min_score() -> i32 {
    env::var("JOB_MIN_SCORE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(70)
}

fn get_max_alerts() -> usize {
    env::var("JOB_MAX_ALERTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10)
}

fn format_job_alert(job: &JobRecord) -> String {
    let badge = if job.score >= 85 {
        "🔥 Fortement recommandé"
    } else if job.score >= 70 {
        "⭐ Bonne opportunité"
    } else {
        "📌 Piste secondaire"
    };

    let matched = if job.matched_skills.is_empty() {
        "Non détaillées".to_string()
    } else {
        job.matched_skills.clone()
    };
    let missing = if job.missing_skills.is_empty() {
        "Aucune lacune majeure détectée".to_string()
    } else {
        job.missing_skills.clone()
    };

    format!(
        "{} ({}/100)\n\n\
         Poste : {}\n\
         Entreprise : {}\n\
         Lieu : {}\n\
         Salaire : {}\n\
         Source : {} ({})\n\n\
         Points forts : {}\n\
         À surveiller : {}\n\
         Avis : {}",
        badge,
        job.score,
        job.title,
        job.company,
        job.location,
        job.salary,
        job.source,
        job.published_at,
        matched,
        missing,
        job.score_reason
    )
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

fn now_ymd_hms() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn today_ymd() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// Formate un message de synthèse Telegram concis après traitement/soumission en mode automatique.
#[allow(clippy::too_many_arguments)]
fn format_auto_apply_summary(
    job: &JobRecord,
    ats_keywords: &[String],
    channel_label: &str,
    target_status: &str,
    cv_filename: &str,
    letter_filename: &str,
    output_dir_display: &str,
    timestamp: &str,
) -> String {
    let top_kws = if ats_keywords.is_empty() {
        "Aucun mot-clé spécifique".to_string()
    } else {
        ats_keywords
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };

    format!(
        "🤖 Traitement automatique terminé\n\n\
         • Poste : {}\n\
         • Entreprise : {}\n\
         • Score : {}/100\n\
         • Mots-clés ATS : {}\n\
         • Canal / Statut : {} (`{}`)\n\
         • PDF validés : {} | {}\n\
         • Dossier : {}\n\
         🕒 {}",
        job.title,
        job.company,
        job.score,
        top_kws,
        channel_label,
        target_status,
        cv_filename,
        letter_filename,
        output_dir_display,
        timestamp
    )
}

fn build_options_view(db: &JobDb, output_dir: &Path) -> (String, Value) {
    let settings = db.get_agent_settings().unwrap_or_default();
    let used_today = db.count_auto_applies_on_date(&today_ymd()).unwrap_or(0);
    let auto_badge = if settings.auto_apply_enabled {
        "🟢 ON"
    } else {
        "🔴 OFF"
    };
    let toggle_label = if settings.auto_apply_enabled {
        "🟢 Auto-Postulation : ON (Passer OFF)"
    } else {
        "🔴 Auto-Postulation : OFF (Passer ON)"
    };
    let output_display = pdf_gen::format_display_path(output_dir);

    let text = format!(
        "⚙️ job_agent — Options persistantes (SQLite)\n\n\
         • Auto-Postulation : {}\n\
         • Seuil minimum auto : {}/100\n\
         • Plafond quotidien : {}/{} aujourd'hui\n\
         • Canaux autorisés : {}\n\
         • 📁 Dossier PDF : {}\n\n\
         Mode OFF = brouillon en attente d'approbation Telegram.\n\
         Mode ON = passage direct au statut canal après validation cv_validator + PDF.\n\n\
         🕒 Mis à jour : {}",
        auto_badge,
        settings.auto_apply_min_score,
        used_today,
        settings.auto_apply_daily_limit,
        settings.enabled_channels.label(),
        output_display,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": toggle_label, "callback_data": "opt:toggle_auto" }
            ],
            [
                { "text": "➖ Seuil -5", "callback_data": "opt:score:-5" },
                { "text": format!("🎯 {}/100", settings.auto_apply_min_score), "callback_data": "opt:refresh" },
                { "text": "➕ Seuil +5", "callback_data": "opt:score:+5" }
            ],
            [
                { "text": "➖ Limite -1", "callback_data": "opt:limit:-1" },
                { "text": format!("📊 {}/jour", settings.auto_apply_daily_limit), "callback_data": "opt:refresh" },
                { "text": "➕ Limite +1", "callback_data": "opt:limit:+1" }
            ],
            [
                { "text": format!("📡 Canal : {} (Changer)", settings.enabled_channels.as_str()), "callback_data": "opt:cycle_channel" }
            ],
            [
                { "text": "🔄 Actualiser", "callback_data": "opt:refresh" },
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]
        ]
    });

    (text, markup)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn build_main_menu_view(db: &JobDb, min_score: i32) -> (String, Value) {
    let (valid_count, rejected_count) = db
        .count_offers_by_threshold(min_score as i64)
        .unwrap_or((0, 0));
    let stats = db.get_stats().unwrap_or_default();
    let settings = db.get_agent_settings().unwrap_or_default();
    let used_today = db.count_auto_applies_on_date(&today_ymd()).unwrap_or(0);
    let auto_status = if settings.auto_apply_enabled {
        format!(
            "🟢 ON (seuil >= {}, {}/{}/j, {})",
            settings.auto_apply_min_score,
            used_today,
            settings.auto_apply_daily_limit,
            settings.enabled_channels.as_str()
        )
    } else {
        "🔴 OFF (approbation Telegram)".to_string()
    };

    let text = format!(
        "💼 job_agent — Menu principal\n\n\
         📊 Mémoire SQLite : {} offre(s) (✅ {} validée(s) >= {}/100 | ❌ {} écartée(s))\n\
         🔒 Brouillons : {} | 🤖 Auto traitées : {} | 💾 Sauvegardées : {}\n\
         ⚙️ Auto-Postulation : {}\n\n\
         Commandes : /start, /offres, /apply_portals [N], /options, /scan, /generate <id>, /keywords, /stats\n\
         🕒 Mis à jour : {}",
        stats.total,
        valid_count,
        min_score,
        rejected_count,
        stats.en_preparation,
        stats.auto_traitees,
        stats.sauvegardees,
        auto_status,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": format!("📋 Offres (✅ {} / ❌ {})", valid_count, rejected_count), "callback_data": "offers:menu" }
            ],
            [
                { "text": "🌐 Postuler portails (/apply_portals)", "callback_data": "menu:apply_portals" }
            ],
            [
                { "text": "🔎 Lancer un scan", "callback_data": "menu:scan" },
                { "text": "⚙️ Options", "callback_data": "menu:options" }
            ],
            [
                { "text": "📊 Statistiques", "callback_data": "menu:stats" },
                { "text": "🏷️ Mots-clés", "callback_data": "menu:keywords" },
                { "text": "🔄 Actualiser", "callback_data": "menu:main" }
            ]
        ]
    });

    (text, markup)
}

const OFFERS_PER_PAGE: usize = 5;

fn format_offer_button_label(job: &JobRecord) -> String {
    let badge = if job.score >= 85 {
        "🔥"
    } else if job.score >= 70 {
        "⭐"
    } else {
        "📌"
    };
    let short_title = truncate_chars(&job.title, 22);
    let short_company = truncate_chars(&job.company, 16);
    let label = format!(
        "{} {}% | {} • {}",
        badge, job.score, short_title, short_company
    );
    truncate_chars(&label, 48)
}

fn job_inline_keyboard(job: &JobRecord, origin: Option<&str>, page: usize) -> Value {
    let origin_tag = origin.unwrap_or("alert");
    let mut rows = vec![
        json!([
            { "text": "✅ Postuler", "callback_data": format!("apply:{}", job.id) },
            { "text": "🔗 Voir l'offre", "url": job.url }
        ]),
        json!([
            { "text": "💾 Sauvegarder", "callback_data": format!("save:{}:{}:{}", job.id, origin_tag, page) },
            { "text": "🔍 Analyser", "callback_data": format!("detail:{}", job.id) },
            { "text": "❌ Ignorer", "callback_data": format!("ignore:{}:{}:{}", job.id, origin_tag, page) }
        ]),
    ];

    let mut nav_row = Vec::new();
    if let Some(orig) = origin {
        let back_cb = match orig {
            "rejected" => format!("offers:rejected:{}", page),
            "valid" => format!("offers:valid:{}", page),
            _ => "offers:menu".to_string(),
        };
        nav_row.push(json!({ "text": "⬅️ Retour à la liste", "callback_data": back_cb }));
    }
    nav_row.push(json!({ "text": "🏠 Menu principal", "callback_data": "menu:main" }));
    rows.push(Value::Array(nav_row));

    json!({ "inline_keyboard": rows })
}

fn build_offers_dashboard(db: &JobDb, min_score: i32) -> (String, Value) {
    let (valid_count, rejected_count) = db
        .count_offers_by_threshold(min_score as i64)
        .unwrap_or((0, 0));

    let text = format!(
        "📋 Consultation des offres (seuil >= {}/100)\n\n\
         ✅ Offres validées : {}\n\
         ❌ Offres écartées : {}\n\n\
         Choisis une liste ci-dessous pour consulter ou repêcher une offre :\n\
         🕒 Mis à jour : {}",
        min_score,
        valid_count,
        rejected_count,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": format!("✅ Offres validées ({})", valid_count), "callback_data": "offers:valid:0" },
                { "text": format!("❌ Offres écartées ({})", rejected_count), "callback_data": "offers:rejected:0" }
            ],
            [
                { "text": "🔄 Actualiser", "callback_data": "offers:menu" },
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]
        ]
    });

    (text, markup)
}

fn build_offers_list_view(
    heading: &str,
    all_offers: &[JobRecord],
    origin: &str,
    requested_page: usize,
) -> (String, Value) {
    let total = all_offers.len();
    let total_pages = total.div_ceil(OFFERS_PER_PAGE).max(1);
    let page = requested_page.min(total_pages - 1);
    let refresh_cb = format!("offers:{}:{}", origin, page);

    if total == 0 {
        let text = format!(
            "{}\n\nAucune offre dans cette catégorie pour le moment.\n\n🕒 Mis à jour : {}",
            heading,
            now_hms()
        );
        let markup = json!({
            "inline_keyboard": [
                [
                    { "text": "🔄 Actualiser", "callback_data": refresh_cb },
                    { "text": "⬅️ Retour", "callback_data": "offers:menu" },
                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                ]
            ]
        });
        return (text, markup);
    }

    let start = page * OFFERS_PER_PAGE;
    let end = (start + OFFERS_PER_PAGE).min(total);
    let page_offers = &all_offers[start..end];

    let text = format!(
        "{}\n{} offre(s) • Page {}/{}\n\n\
         Sélectionne une offre ci-dessous pour voir le détail et postuler :\n\n\
         🕒 Mis à jour : {}",
        heading,
        total,
        page + 1,
        total_pages,
        now_hms()
    );

    // 1 bouton descriptif pleine largeur par offre (5 max par page)
    let mut rows: Vec<Value> = Vec::new();
    for job in page_offers {
        rows.push(json!([
            {
                "text": format_offer_button_label(job),
                "callback_data": format!("offer_open:{}:{}:{}", job.row_id, origin, page)
            }
        ]));
    }

    // Barre de pagination si plus de 5 offres
    if total_pages > 1 {
        let prev_page = page.saturating_sub(1);
        let next_page = (page + 1).min(total_pages - 1);
        rows.push(json!([
            { "text": "⬅️ Préc.", "callback_data": format!("offers:{}:{}", origin, prev_page) },
            { "text": format!("{}/{}", page + 1, total_pages), "callback_data": refresh_cb },
            { "text": "Suiv. ➡️", "callback_data": format!("offers:{}:{}", origin, next_page) }
        ]));
    }

    // Barre de navigation fixe en bas
    rows.push(json!([
        { "text": "🔄 Actualiser", "callback_data": refresh_cb },
        { "text": "⬅️ Retour", "callback_data": "offers:menu" },
        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
    ]));

    (text, json!({ "inline_keyboard": rows }))
}

fn build_offer_detail_text(job: &JobRecord, status_note: Option<&str>) -> String {
    let note_line = match status_note {
        Some(n) => format!("{}\n\n", n),
        None => String::new(),
    };
    format!(
        "[#{}] Statut : {}\n{}{}\n\n🕒 Mis à jour : {}",
        job.row_id,
        job.status,
        note_line,
        format_job_alert(job),
        now_hms()
    )
}

fn build_stats_view(db: &JobDb) -> (String, Value) {
    let body = match db.get_stats() {
        Ok(s) => format!(
            "📊 Mémoire SQLite (jobs.db)\n\
             • Total offres : {}\n\
             • Nouvelles : {}\n\
             • Sauvegardées : {}\n\
             • Brouillons (verrouillés) : {}\n\
             • Auto traitées / prêtes : {}\n\
             • Ignorées : {}\n\
             • Score moyen : {:.1}/100\n\n\
             🕒 Mis à jour : {}",
            s.total,
            s.nouvelles,
            s.sauvegardees,
            s.en_preparation,
            s.auto_traitees,
            s.ignorees,
            s.avg_score,
            now_hms()
        ),
        Err(e) => format!("Erreur lecture SQLite : {}\n🕒 {}", e, now_hms()),
    };
    let markup = json!({
        "inline_keyboard": [[
            { "text": "🔄 Actualiser", "callback_data": "menu:stats" },
            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
        ]]
    });
    (body, markup)
}

fn build_keywords_view(ctx: &CandidateContext) -> (String, Value) {
    let body = format!(
        "🔎 Requêtes de recherche ({}) :\n• {}\n\n🏷️ Mots-clés prioritaires ({}) :\n{}\n\n🕒 Mis à jour : {}",
        ctx.search_queries.len(),
        ctx.search_queries.join("\n• "),
        ctx.priority_keywords.len(),
        ctx.priority_keywords.join(", "),
        now_hms()
    );
    let markup = json!({
        "inline_keyboard": [[
            { "text": "🔄 Actualiser", "callback_data": "menu:keywords" },
            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
        ]]
    });
    (body, markup)
}

/// Retourne une catégorie d'erreur sanitisée sans jamais exposer l'URL ni le token Telegram.
fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    if let Some(status) = err.status() {
        return format!("HTTP {}", status.as_u16());
    }
    if err.is_timeout() {
        return "délai dépassé (timeout)".to_string();
    }
    if err.is_connect() {
        return "échec de connexion réseau".to_string();
    }
    if err.is_decode() {
        return "corps JSON illisible".to_string();
    }
    "erreur HTTP/réseau".to_string()
}

/// Validation numérique stricte (`i64`) d'un message Telegram entrant (`chat.id` + `from.id`).
fn is_authorized_message(msg: &Value, allowed_chat_id: i64, allowed_user_id: Option<i64>) -> bool {
    if msg["chat"]["id"].as_i64() != Some(allowed_chat_id) {
        return false;
    }
    match allowed_user_id {
        Some(uid) => msg["from"]["id"].as_i64() == Some(uid),
        None => true,
    }
}

/// Validation numérique stricte (`i64`) d'un `callback_query` Telegram (`message.chat.id` + `from.id`).
fn is_authorized_callback(cb: &Value, allowed_chat_id: i64, allowed_user_id: Option<i64>) -> bool {
    if cb["message"]["chat"]["id"].as_i64() != Some(allowed_chat_id) {
        return false;
    }
    match allowed_user_id {
        Some(uid) => cb["from"]["id"].as_i64() == Some(uid),
        None => true,
    }
}

async fn send_tg_message(
    client: &Client,
    tg_url: &str,
    chat_id: &str,
    text: &str,
    reply_markup: Option<Value>,
) {
    let mut payload = json!({
        "chat_id": chat_id,
        "text": text
    });
    if let Some(markup) = reply_markup {
        payload["reply_markup"] = markup;
    }

    match client
        .post(format!("{}/sendMessage", tg_url))
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            eprintln!(
                "[telegram] sendMessage refusé (HTTP {}).",
                resp.status().as_u16()
            );
        }
        Err(e) => {
            eprintln!(
                "[telegram] Erreur sendMessage ({}).",
                sanitize_reqwest_error(&e)
            );
        }
    }
}

async fn edit_tg_message(
    client: &Client,
    tg_url: &str,
    chat_id: &str,
    message_id: i64,
    text: &str,
    reply_markup: Option<Value>,
) {
    let mut payload = json!({
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text
    });
    if let Some(markup) = reply_markup {
        payload["reply_markup"] = markup;
    }

    match client
        .post(format!("{}/editMessageText", tg_url))
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            eprintln!(
                "[telegram] editMessageText refusé (HTTP {}).",
                resp.status().as_u16()
            );
        }
        Err(e) => {
            eprintln!(
                "[telegram] Erreur editMessageText ({}).",
                sanitize_reqwest_error(&e)
            );
        }
    }
}

async fn send_tg_document(
    client: &Client,
    tg_url: &str,
    chat_id: &str,
    file_path: &Path,
    caption: &str,
) -> Result<(), String> {
    let bytes = fs::read(file_path)
        .map_err(|e| format!("Lecture {} impossible : {}", file_path.display(), e))?;
    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document.pdf")
        .to_string();

    let part = multipart::Part::bytes(bytes)
        .file_name(filename)
        .mime_str("application/pdf")
        .map_err(|e| sanitize_reqwest_error(&e))?;

    let form = multipart::Form::new()
        .text("chat_id", chat_id.to_string())
        .text("caption", caption.to_string())
        .part("document", part);

    let resp = client
        .post(format!("{}/sendDocument", tg_url))
        .multipart(form)
        .send()
        .await
        .map_err(|e| sanitize_reqwest_error(&e))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Telegram sendDocument HTTP {}",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

async fn send_tg_photo(
    client: &Client,
    tg_url: &str,
    chat_id: &str,
    photo_bytes: Vec<u8>,
    filename: &str,
    caption: &str,
    reply_markup: Option<Value>,
) {
    let part = multipart::Part::bytes(photo_bytes)
        .file_name(filename.to_string())
        .mime_str("image/png")
        .unwrap_or_else(|_| multipart::Part::bytes(Vec::new()));
    let mut form = multipart::Form::new()
        .text("chat_id", chat_id.to_string())
        .text("caption", caption.to_string())
        .part("photo", part);
    if let Some(m) = reply_markup.as_ref() {
        form = form.text("reply_markup", m.to_string());
    }
    match client
        .post(format!("{}/sendPhoto", tg_url))
        .multipart(form)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => {
            eprintln!(
                "[telegram] sendPhoto refusé (HTTP {}), repli sendMessage.",
                r.status().as_u16()
            );
            send_tg_message(client, tg_url, chat_id, caption, reply_markup).await;
        }
        Err(e) => {
            eprintln!(
                "[telegram] Erreur sendPhoto ({}), repli sendMessage.",
                sanitize_reqwest_error(&e)
            );
            send_tg_message(client, tg_url, chat_id, caption, reply_markup).await;
        }
    }
}

/// Soumet jusqu'à `N` meilleures offres scorées de `job_agent` (avec URL directe) au worker
/// navigateur isolé `rx-node/ats_worker` (`POST /jobs/enqueue`), en attachant en priorité
/// le CV Typst ciblé validé par `cv_validator::inspect_pdf_file`, sinon le CV statique FR/EN.
async fn run_apply_portals_session(
    candidates: Vec<JobRecord>,
    min_score: i32,
    workspace_dir: PathBuf,
    job_agent_dir: PathBuf,
    tg_client: Client,
    tg_url: String,
    chat_id: String,
) {
    let worker_cfg = match AtsWorkerConfig::load_from_workspace(&workspace_dir) {
        Ok(c) => c,
        Err(e) => {
            send_tg_message(
                &tg_client,
                &tg_url,
                &chat_id,
                &format!(
                    "❌ Worker ATS non configuré : {}\nAjoute `RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN` et `RX_NOVNC_URL` dans `.env`.\n🕒 {}",
                    e,
                    now_hms()
                ),
                None,
            )
            .await;
            return;
        }
    };

    let Some(gmail_user) = agent_common::read_workspace_env_var(&workspace_dir, "GMAIL_USER")
    else {
        send_tg_message(
            &tg_client,
            &tg_url,
            &chat_id,
            "❌ `GMAIL_USER` manquant dans `.env` pour soumettre sur les portails ATS.",
            None,
        )
        .await;
        return;
    };

    if candidates.is_empty() {
        send_tg_message(
            &tg_client,
            &tg_url,
            &chat_id,
            &format!(
                "ℹ️ Aucune offre `job_agent` éligible (score >= {}/100, URL directe, non encore soumise ATS).\nLance `/scan` ou vérifie `/offres`.\n🕒 {}",
                min_score,
                now_hms()
            ),
            Some(json!({
                "inline_keyboard": [[
                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                ]]
            })),
        )
        .await;
        return;
    }

    let mut lines = vec![format!(
        "🌐 Envoi de {} meilleure(s) offre(s) `job_agent` au worker ATS (RX) :",
        candidates.len()
    )];
    let mut enqueued_ok = 0usize;

    for offer in candidates {
        let cv = match ats_worker::resolve_best_cv_for_job(&workspace_dir, &job_agent_dir, &offer) {
            Ok(c) => c,
            Err(e) => {
                lines.push(format!(
                    "• ⚠️ [#{}] {} ({}) — CV indisponible : {}",
                    offer.row_id, offer.title, offer.company, e
                ));
                continue;
            }
        };

        let payload = match ats_worker::build_enqueue_payload_for_job(
            &workspace_dir,
            &job_agent_dir,
            &offer,
            &gmail_user,
            &cv,
        ) {
            Ok(p) => p,
            Err(e) => {
                lines.push(format!(
                    "• ⚠️ [#{}] {} — {}",
                    offer.row_id, offer.company, e
                ));
                continue;
            }
        };

        match ats_worker::enqueue_job(&worker_cfg, &payload).await {
            Ok(resp) => {
                let _ = JobDb::update_status_by_row_id_on_disk(
                    &job_agent_dir,
                    offer.row_id,
                    db::STATUS_ATS_ENQUEUED,
                );
                enqueued_ok += 1;
                let cv_badge = if cv.is_targeted_typst {
                    "🎯 CV Typst ciblé validé"
                } else {
                    "📄 CV statique"
                };
                lines.push(format!(
                    "• ✅ [#{}] {}/100 — {} @ {} [{}] -> job `{}`\n   {} : {} ({})\n   Offre : {}",
                    offer.row_id,
                    offer.score,
                    offer.title,
                    offer.company,
                    cv.lang.to_uppercase(),
                    resp.job_id,
                    cv_badge,
                    cv.attachment_filename,
                    cv.source_label,
                    offer.url
                ));
            }
            Err(e) => {
                lines.push(format!(
                    "• ❌ [#{}] {} @ {} — échec enqueue : {}",
                    offer.row_id, offer.title, offer.company, e
                ));
            }
        }
    }

    if enqueued_ok > 0 {
        lines.push(
            "\n📡 Surveillance temps réel active : alerte immédiate sur CAPTCHA (noVNC), relais OTP IMAP automatique (4–8 chiffres) et approbation humaine avec capture avant soumission."
                .to_string(),
        );
    }
    lines.push(format!("🕒 {}", now_hms()));

    send_tg_message(
        &tg_client,
        &tg_url,
        &chat_id,
        &lines.join("\n"),
        Some(json!({
            "inline_keyboard": [[
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]]
        })),
    )
    .await;
}

/// Tâche asynchrone non bloquante dédiée au relais d'un code OTP (4 à 8 chiffres) via IMAP
/// lecture seule (`agent_common::fetch_recent_ats_otp_code`) sur ~90 s (6 essais espacés de 15 s).
#[allow(clippy::too_many_arguments)]
fn spawn_otp_relay_task(
    cfg: AtsWorkerConfig,
    job: ats_worker::AtsJobStatus,
    workspace_dir: PathBuf,
    tg_client: Client,
    tg_url: String,
    chat_id: String,
    otp_in_flight: Arc<Mutex<HashSet<String>>>,
) {
    let job_id = job.job_id.clone();
    {
        let mut guard = otp_in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(job_id.clone()) {
            return;
        }
    }

    tokio::spawn(async move {
        let mut delivered = false;
        let domain_hint = job
            .otp_domain_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                let comp = job.company.trim();
                if comp.is_empty() {
                    None
                } else {
                    Some(comp.to_string())
                }
            });

        for attempt in 0..OTP_RELAY_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(OTP_RELAY_INTERVAL_SECS)).await;
                // Vérifie que le job attend toujours un OTP avant d'interroger IMAP à nouveau
                if let Ok(all_jobs) = ats_worker::fetch_jobs_status(&cfg).await
                    && let Some(cur) = all_jobs.iter().find(|j| j.job_id == job_id)
                    && !matches!(
                        cur.status.trim().to_lowercase().as_str(),
                        "needs_otp" | "needs_email_otp" | "awaiting_otp"
                    )
                {
                    delivered = true;
                    break;
                }
            }

            let Ok(imap_cfg) = agent_common::ImapOtpConfig::from_workspace(&workspace_dir) else {
                eprintln!("[ats-otp] Configuration IMAP absente pour {}", job_id);
                break;
            };

            match agent_common::fetch_recent_ats_otp_code(
                &imap_cfg,
                domain_hint.as_deref(),
                job.otp_requested_at,
                5,
            )
            .await
            {
                Ok(Some(otp)) => match ats_worker::send_otp_code(&cfg, &job_id, &otp.code).await {
                    Ok(_) => {
                        delivered = true;
                        send_tg_message(
                                &tg_client,
                                &tg_url,
                                &chat_id,
                                &format!(
                                    "🔑 Code OTP extrait via IMAP et transmis au worker ATS pour {} ({}).\n• Expéditeur : {}\n• Objet : {}\n• Job ID : {}\n🕒 {}",
                                    job.company,
                                    job.role_title,
                                    otp.from_addr,
                                    otp.subject,
                                    job_id,
                                    now_hms()
                                ),
                                None,
                            )
                            .await;
                        break;
                    }
                    Err(e) => {
                        eprintln!("[ats-otp] Échec POST /jobs/{}/otp : {}", job_id, e);
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    eprintln!("[ats-otp] Lecture IMAP OTP ({}) : {}", job_id, e);
                }
            }
        }

        if !delivered {
            let alert = ats_worker::format_otp_timeout_alert(&job, &cfg.novnc_url);
            let kb = json!({
                "inline_keyboard": [[
                    { "text": "⏭️ Ignorer", "callback_data": format!("ats:cancel:{}", job_id) }
                ]]
            });
            send_tg_message(&tg_client, &tg_url, &chat_id, &alert, Some(kb)).await;
        }

        let mut guard = otp_in_flight.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&job_id);
    });
}

/// Boucle légère de surveillance `GET {RX_ATS_WORKER_URL}/jobs/status` (toutes les 10 s) :
/// gère `needs_human_captcha`, `needs_otp` (relais IMAP non bloquant ~90 s),
/// `awaiting_submit_approval` (capture PNG + `warnings`), `submitted` et `failed`.
#[allow(clippy::too_many_arguments)]
async fn tick_ats_worker_monitor(
    notified_states: &Arc<Mutex<HashSet<(String, String)>>>,
    otp_in_flight: &Arc<Mutex<HashSet<String>>>,
    workspace_dir: &Path,
    job_agent_dir: &Path,
    tg_client: &Client,
    tg_url: &str,
    chat_id: &str,
) {
    let Ok(cfg) = AtsWorkerConfig::load_from_workspace(workspace_dir) else {
        return;
    };

    let jobs = match ats_worker::fetch_jobs_status(&cfg).await {
        Ok(list) => list,
        Err(_) => return,
    };

    for job in jobs {
        let status_norm = job.status.trim().to_lowercase();
        if matches!(status_norm.as_str(), "filling" | "queued") {
            // Autorise de futures alertes si un CAPTCHA ou OTP survient à une étape ultérieure
            let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|(jid, st)| {
                jid != &job.job_id || matches!(st.as_str(), "submitted" | "failed")
            });
            continue;
        }

        let state_key = (job.job_id.clone(), status_norm.clone());
        let is_new_state = {
            let guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
            !guard.contains(&state_key)
        };
        if !is_new_state {
            continue;
        }

        match status_norm.as_str() {
            "needs_human_captcha" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                let alert = ats_worker::format_captcha_alert(&job, &cfg.novnc_url);
                let kb = json!({
                    "inline_keyboard": [
                        [
                            { "text": "✅ CAPTCHA résolu — Reprendre", "callback_data": format!("ats:resume:{}", job.job_id) }
                        ],
                        [
                            { "text": "⏭️ Ignorer", "callback_data": format!("ats:cancel:{}", job.job_id) }
                        ]
                    ]
                });
                send_tg_message(tg_client, tg_url, chat_id, &alert, Some(kb)).await;
            }
            "needs_otp" | "needs_email_otp" | "awaiting_otp" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                spawn_otp_relay_task(
                    cfg.clone(),
                    job,
                    workspace_dir.to_path_buf(),
                    tg_client.clone(),
                    tg_url.to_string(),
                    chat_id.to_string(),
                    Arc::clone(otp_in_flight),
                );
            }
            "awaiting_submit_approval" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                let summary = ats_worker::format_submit_approval_summary(&job);
                let kb = json!({
                    "inline_keyboard": [[
                        { "text": "✅ Approuver & Soumettre", "callback_data": format!("ats:submit:{}", job.job_id) },
                        { "text": "❌ Annuler", "callback_data": format!("ats:cancel:{}", job.job_id) }
                    ]]
                });
                if let Some(png_bytes) = ats_worker::fetch_job_screenshot_bytes(&cfg, &job).await {
                    send_tg_photo(
                        tg_client,
                        tg_url,
                        chat_id,
                        png_bytes,
                        &format!("ats_{}.png", job.job_id),
                        &summary,
                        Some(kb),
                    )
                    .await;
                } else {
                    send_tg_message(tg_client, tg_url, chat_id, &summary, Some(kb)).await;
                }
            }
            "submitted" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                if let Some(row_id) = job.resolved_offer_row_id() {
                    let _ = JobDb::update_status_by_row_id_on_disk(
                        job_agent_dir,
                        row_id,
                        db::STATUS_ATS_SUBMITTED,
                    );
                }
                let confirmation_line = job
                    .confirmation_text
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|c| {
                        format!(
                            "\n• Confirmation : {}",
                            c.chars().take(240).collect::<String>()
                        )
                    })
                    .unwrap_or_default();
                send_tg_message(
                    tg_client,
                    tg_url,
                    chat_id,
                    &format!(
                        "✅ Candidature ATS soumise avec succès !\n• Entreprise : {}\n• Poste : {}\n• Job ID : {}{}\n🕒 {}",
                        job.company,
                        job.role_title,
                        job.job_id,
                        confirmation_line,
                        now_hms()
                    ),
                    None,
                )
                .await;
            }
            "failed" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                if let Some(row_id) = job.resolved_offer_row_id() {
                    let _ = JobDb::update_status_by_row_id_on_disk(
                        job_agent_dir,
                        row_id,
                        db::STATUS_ATS_FAILED,
                    );
                }
                let msg = ats_worker::format_failed_alert(&job, &now_hms());
                send_tg_message(tg_client, tg_url, chat_id, &msg, None).await;
            }
            _ => {}
        }
    }
}

async fn run_pdf_pipeline_and_notify(
    ctx: &CandidateContext,
    db: &JobDb,
    job: &JobRecord,
    tg_client: &Client,
    tg_url: &str,
    chat_id: &str,
) {
    let Some(_gen_guard) =
        offer_gen_registry().try_acquire(job.row_id, Duration::from_secs(OFFER_GEN_DEBOUNCE_SECS))
    else {
        send_tg_message(
            tg_client,
            tg_url,
            chat_id,
            &format!(
                "⏳ Génération PDF déjà en cours ou tout juste effectuée pour [#{}] {} (double-clic ignoré).",
                job.row_id, job.title
            ),
            None,
        )
        .await;
        return;
    };

    send_tg_message(
        tg_client,
        tg_url,
        chat_id,
        &format!(
            "⏳ Analyse ATS et génération des PDF (CV + Lettre) en cours pour [#{}] {} — {}...",
            job.row_id, job.title, job.company
        ),
        None,
    )
    .await;

    let analyse = match pdf_gen::analyser_offre(job, &ctx.profil).await {
        Ok(a) => a,
        Err(e) => {
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!("❌ Erreur analyse ATS : {}", e),
                None,
            )
            .await;
            return;
        }
    };

    let cv_res = pdf_gen::generer_cv_pdf(&ctx.base_dir, db, job, &analyse).await;
    let lettre_res = pdf_gen::generer_lettre_pdf(&ctx.base_dir, job, &analyse, &ctx.profil).await;

    match (cv_res, lettre_res) {
        (Ok(cv_sel), Ok(lettre_path)) => {
            let output_dir_display = pdf_gen::format_display_path(&ctx.base_dir.join("output"));
            let letter_filename = lettre_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Lettre.pdf")
                .to_string();
            println!(
                "[pdf_gen] PDF enregistrés dans {} : {} | {}",
                output_dir_display, cv_sel.source_filename, letter_filename
            );

            let settings = db.get_agent_settings().unwrap_or_default();
            let today = today_ymd();
            let used_today = db.count_auto_applies_on_date(&today).unwrap_or(0);
            let decision = db::evaluate_auto_apply_decision(&settings, job.score, used_today, true);

            let cv_status_note = if cv_sel.reused {
                format!(
                    "♻️ CV existant réutilisé ({}) — correspondance {} %",
                    cv_sel.source_filename, cv_sel.match_pct
                )
            } else {
                format!(
                    "📄 Nouveau CV ciblé généré ({} | famille : {})",
                    cv_sel.source_filename, cv_sel.famille_poste
                )
            };
            let _ = send_tg_document(
                tg_client,
                tg_url,
                chat_id,
                &cv_sel.path,
                &format!(
                    "{} ({}) — {} @ {}",
                    cv_status_note,
                    analyse.langue.to_uppercase(),
                    job.title,
                    job.company
                ),
            )
            .await;
            let _ = send_tg_document(
                tg_client,
                tg_url,
                chat_id,
                &lettre_path,
                &format!(
                    "✉️ Lettre de motivation ({}) — {} @ {}",
                    analyse.langue.to_uppercase(),
                    job.title,
                    job.company
                ),
            )
            .await;

            match decision {
                db::AutoApplyDecision::Proceed {
                    target_status,
                    channel_label,
                } => {
                    let _ = db.update_status(&job.id, target_status);
                    let _ = db.record_auto_apply(
                        &job.id,
                        &today,
                        settings.enabled_channels.as_str(),
                        target_status,
                        &cv_sel.source_filename,
                        &letter_filename,
                    );
                    let summary = format_auto_apply_summary(
                        job,
                        &analyse.mots_cles_ats,
                        channel_label,
                        target_status,
                        &cv_sel.source_filename,
                        &letter_filename,
                        &output_dir_display,
                        &now_ymd_hms(),
                    );
                    send_tg_message(tg_client, tg_url, chat_id, &summary, None).await;
                }
                db::AutoApplyDecision::HoldDraft { reason } => {
                    let _ = db.mark_draft(&job.id);
                    let gate = db::check_external_submission_gate(db::STATUS_DRAFT, false);
                    debug_assert_eq!(
                        gate,
                        db::ExternalSubmissionGate::BlockedMissingTelegramConfirmation
                    );
                    send_tg_message(
                        tg_client,
                        tg_url,
                        chat_id,
                        &format!(
                            "🔒 Dossier prêt et verrouillé au statut `{}` ({}).\n{}\n📁 Dossier PDF : {}\n📄 Fichiers validés : {} | {}\nMots-clés ATS : {}\nLien officiel : {}",
                            db::STATUS_DRAFT,
                            reason,
                            cv_status_note,
                            output_dir_display,
                            cv_sel.source_filename,
                            letter_filename,
                            analyse.mots_cles_ats.join(", "),
                            job.url
                        ),
                        None,
                    )
                    .await;
                }
            }
        }
        (cv_r, let_r) => {
            let mut errs = Vec::new();
            if let Err(e) = cv_r {
                errs.push(format!("CV : {}", e));
            }
            if let Err(e) = let_r {
                errs.push(format!("Lettre : {}", e));
            }
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!("❌ Erreur lors de la génération PDF :\n{}", errs.join("\n")),
                None,
            )
            .await;
        }
    }
}

/// Traite automatiquement une offre éligible lorsque `auto_apply_enabled = ON` :
/// génération CV + Lettre -> validation déterministe `cv_validator` + PDF -> mise à jour SQLite ->
/// envoi des PDF et du résumé concis sur Telegram. Retourne `true` si traitée en mode auto.
async fn try_auto_apply_offer(
    ctx: &CandidateContext,
    db: &JobDb,
    job: &JobRecord,
    tg_client: &Client,
    tg_url: &str,
    chat_id: &str,
) -> bool {
    let settings = db.get_agent_settings().unwrap_or_default();
    let today = today_ymd();
    let used_today = db.count_auto_applies_on_date(&today).unwrap_or(0);

    if !matches!(
        db::evaluate_auto_apply_decision(&settings, job.score, used_today, true),
        db::AutoApplyDecision::Proceed { .. }
    ) {
        return false;
    }

    let Some(_gen_guard) =
        offer_gen_registry().try_acquire(job.row_id, Duration::from_secs(OFFER_GEN_DEBOUNCE_SECS))
    else {
        return false;
    };

    let Ok(analyse) = pdf_gen::analyser_offre(job, &ctx.profil).await else {
        eprintln!(
            "[auto_apply] Analyse ATS échouée pour [#{}] {} -> maintenue en brouillon/alerte.",
            job.row_id, job.title
        );
        return false;
    };

    let cv_res = pdf_gen::generer_cv_pdf(&ctx.base_dir, db, job, &analyse).await;
    let lettre_res = pdf_gen::generer_lettre_pdf(&ctx.base_dir, job, &analyse, &ctx.profil).await;

    let (Ok(cv_sel), Ok(lettre_path)) = (cv_res, lettre_res) else {
        eprintln!(
            "[auto_apply] Validation CV/Lettre échouée pour [#{}] {} -> aucun passage auto.",
            job.row_id, job.title
        );
        return false;
    };

    // Re-vérifie le quota SQLite et la décision finale après génération et validation PDF
    let fresh_settings = db.get_agent_settings().unwrap_or(settings);
    let fresh_used = db.count_auto_applies_on_date(&today).unwrap_or(used_today);
    let db::AutoApplyDecision::Proceed {
        target_status,
        channel_label,
    } = db::evaluate_auto_apply_decision(&fresh_settings, job.score, fresh_used, true)
    else {
        let _ = db.mark_draft(&job.id);
        return false;
    };

    let output_dir_display = pdf_gen::format_display_path(&ctx.base_dir.join("output"));
    let letter_filename = lettre_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Lettre.pdf")
        .to_string();

    println!(
        "[auto_apply] Offre [#{}] {} @ {} -> statut={} | canal={} | PDF : {} ({} | {})",
        job.row_id,
        job.title,
        job.company,
        target_status,
        fresh_settings.enabled_channels.as_str(),
        output_dir_display,
        cv_sel.source_filename,
        letter_filename
    );

    let _ = db.update_status(&job.id, target_status);
    let _ = db.record_auto_apply(
        &job.id,
        &today,
        fresh_settings.enabled_channels.as_str(),
        target_status,
        &cv_sel.source_filename,
        &letter_filename,
    );

    let _ = send_tg_document(
        tg_client,
        tg_url,
        chat_id,
        &cv_sel.path,
        &format!(
            "📄 CV validé ({}) — {} @ {}",
            analyse.langue.to_uppercase(),
            job.title,
            job.company
        ),
    )
    .await;
    let _ = send_tg_document(
        tg_client,
        tg_url,
        chat_id,
        &lettre_path,
        &format!(
            "✉️ Lettre validée ({}) — {} @ {}",
            analyse.langue.to_uppercase(),
            job.title,
            job.company
        ),
    )
    .await;

    let summary = format_auto_apply_summary(
        job,
        &analyse.mots_cles_ats,
        channel_label,
        target_status,
        &cv_sel.source_filename,
        &letter_filename,
        &output_dir_display,
        &now_ymd_hms(),
    );
    send_tg_message(tg_client, tg_url, chat_id, &summary, None).await;
    true
}

/// Exécute un cycle complet de veille Phase 1 : collecte -> déduplication SQLite -> scoring /100 -> alertes / auto-postulation Telegram.
async fn run_scan_cycle(
    ctx: &CandidateContext,
    db: &JobDb,
    tg_client: Option<(&Client, &str, &str)>,
    dry_run: bool,
) -> Result<ScanSummary, String> {
    let min_score = get_min_score();
    let max_alerts = get_max_alerts();

    let raw_jobs = collector::collect_jobs(ctx).await;
    let collected = raw_jobs.len();

    let mut new_jobs = Vec::new();
    for raw in raw_jobs {
        match db.exists(&raw.id) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                eprintln!("[db] Erreur vérification doublon : {}", e);
                continue;
            }
        }

        let scored = llm::score_job(ctx, &raw).await;
        if dry_run {
            let mode = if scored.via_llm { "LLM" } else { "heuristique" };
            println!("  [score:{}] {:>3}/100 — {}", mode, scored.score, raw.title);
        }
        let record = JobRecord {
            row_id: 0,
            id: raw.id,
            source: raw.source,
            title: raw.title,
            company: raw.company,
            location: raw.location,
            salary: raw.salary,
            published_at: raw.published_at,
            url: raw.url,
            description: raw.description,
            score: scored.score,
            score_reason: scored.reason,
            matched_skills: scored.matched_skills.join(", "),
            missing_skills: scored.missing_skills.join(", "),
            status: "nouvelle".to_string(),
            notified: false,
        };

        if let Err(e) = db.insert(&record) {
            eprintln!("[db] Erreur insertion offre : {}", e);
            continue;
        }
        let persisted = db.get_by_id(&record.id).ok().flatten().unwrap_or(record);
        new_jobs.push(persisted);
    }

    let new_inserted = new_jobs.len();
    new_jobs.sort_by_key(|a| std::cmp::Reverse(a.score));

    let mut notified = 0usize;
    let mut auto_processed = 0usize;
    let settings = db.get_agent_settings().unwrap_or_default();

    for job in new_jobs
        .iter()
        .filter(|j| {
            j.score >= min_score
                || (settings.auto_apply_enabled && j.score >= settings.auto_apply_min_score)
        })
        .take(max_alerts)
    {
        if dry_run {
            println!(
                "  [{}/100] {} — {} ({}) [{}]\n    -> {}",
                job.score, job.title, job.company, job.location, job.source, job.url
            );
            notified += 1;
        } else if let Some((client, tg_url, chat_id)) = tg_client {
            if settings.auto_apply_enabled
                && try_auto_apply_offer(ctx, db, job, client, tg_url, chat_id).await
            {
                let _ = db.mark_notified(&job.id);
                auto_processed += 1;
                notified += 1;
                continue;
            }
            if job.score >= min_score {
                let msg = format_job_alert(job);
                send_tg_message(
                    client,
                    tg_url,
                    chat_id,
                    &msg,
                    Some(job_inline_keyboard(job, None, 0)),
                )
                .await;
                let _ = db.mark_notified(&job.id);
                notified += 1;
            }
        }
    }

    Ok(ScanSummary {
        collected,
        new_inserted,
        notified,
        auto_processed,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    load_env_files();

    let args: Vec<String> = env::args().collect();
    let scan_once = args.iter().any(|a| a == "--scan-once");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let list_offers = args.iter().any(|a| a == "--list-offers");
    let test_jobillico = args.iter().any(|a| a == "--test-jobillico");
    let generate_top = args.iter().any(|a| a == "--generate-top");
    let generate_arg = args
        .iter()
        .position(|a| a == "--generate")
        .and_then(|idx| args.get(idx + 1).cloned());
    let backup_db_arg = args
        .iter()
        .position(|a| a == "--backup-db")
        .and_then(|idx| args.get(idx + 1).cloned());
    let restore_db_arg = args
        .iter()
        .position(|a| a == "--restore-db")
        .and_then(|idx| args.get(idx + 1).cloned());

    let ctx = context::load_context().map_err(|e| format!("Erreur contexte : {}", e))?;
    if let Some(src_backup) = restore_db_arg {
        let restored = JobDb::restore_from_backup(Path::new(&src_backup), &ctx.base_dir)?;
        let stats = restored.get_stats()?;
        println!(
            "Base SQLite restaurée depuis {} ({} offre(s)).",
            src_backup, stats.total
        );
        return Ok(());
    }
    let db = JobDb::open(&ctx.base_dir)?;
    if let Some(dest_backup) = backup_db_arg {
        let bytes = db.backup_to_path(Path::new(&dest_backup))?;
        println!(
            "Sauvegarde SQLite écrite : {} ({} octets).",
            dest_backup, bytes
        );
        return Ok(());
    }

    if test_jobillico {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
            .build()?;
        let jobs = collector::fetch_jobillico_qc(&client, "analyste cybersécurité").await?;
        println!("Test Jobillico : {} offre(s) extraite(s)", jobs.len());
        for job in jobs.iter().take(6) {
            let status = match client.get(&job.url).send().await {
                Ok(r) => r.status().as_u16().to_string(),
                Err(e) => format!("ERR({})", e),
            };
            println!(
                "  [HTTP {}] {} @ {} ({})\n    -> {}",
                status, job.title, job.company, job.location, job.url
            );
        }
        return Ok(());
    }

    if list_offers {
        let min_score = get_min_score() as i64;
        let valid = db.get_valid_offers(min_score, 20)?;
        let rejected = db.get_rejected_offers(min_score, 20)?;
        println!("=== Offres validées ({}) ===", valid.len());
        for j in valid {
            println!(
                "  [#{}] {}/100 — {} @ {} ({}) [{}]",
                j.row_id, j.score, j.title, j.company, j.location, j.status
            );
        }
        println!("=== Offres écartées ({}) ===", rejected.len());
        for j in rejected {
            println!(
                "  [#{}] {}/100 — {} @ {} ({}) [{}]",
                j.row_id, j.score, j.title, j.company, j.location, j.status
            );
        }
        return Ok(());
    }

    if generate_top || generate_arg.is_some() {
        let target_job = if let Some(id_str) = generate_arg {
            if let Ok(row_id) = id_str.parse::<i64>() {
                db.get_offer_by_id(row_id)?
            } else {
                db.get_by_id(&id_str)?
            }
        } else {
            db.get_valid_offers(get_min_score() as i64, 1)?
                .into_iter()
                .next()
        };

        let Some(job) = target_job else {
            return Err("Aucune offre trouvée dans jobs.db pour la génération PDF.".into());
        };

        println!(
            "Génération PDF Phase 2 pour [#{}] ({}/100) {} — {}",
            job.row_id, job.score, job.title, job.company
        );
        let analyse = pdf_gen::analyser_offre(&job, &ctx.profil).await?;
        println!(
            "Analyse ATS ({}) : {}",
            analyse.langue,
            analyse.mots_cles_ats.join(", ")
        );
        let cv_sel = pdf_gen::generer_cv_pdf(&ctx.base_dir, &db, &job, &analyse).await?;
        if cv_sel.reused {
            println!(
                "♻️ CV existant réutilisé ({}) — correspondance {} % (famille : {}) -> {}",
                cv_sel.source_filename,
                cv_sel.match_pct,
                cv_sel.famille_poste,
                cv_sel.path.display()
            );
        } else {
            println!(
                "Nouveau CV généré (famille : {}) : {}",
                cv_sel.famille_poste,
                cv_sel.path.display()
            );
        }
        let lettre_path =
            pdf_gen::generer_lettre_pdf(&ctx.base_dir, &job, &analyse, &ctx.profil).await?;
        println!("Lettre générée : {}", lettre_path.display());
        let _ = db.mark_draft(&job.id);
        println!(
            "Statut verrouillé : {} (aucun envoi externe automatique).",
            db::STATUS_DRAFT
        );
        return Ok(());
    }

    println!(
        "job_agent initialisé | contexte : {} | SQLite : {} | PDF output : {}",
        pdf_gen::format_display_path(&ctx.base_dir.join("contexte")),
        pdf_gen::format_display_path(&db.db_path),
        pdf_gen::format_display_path(&ctx.base_dir.join("output"))
    );
    println!(
        "Requêtes dynamiques ({}) : {}",
        ctx.search_queries.len(),
        ctx.search_queries.join(" | ")
    );
    println!(
        "Mots-clés prioritaires ({}) chargés.",
        ctx.priority_keywords.len()
    );

    if scan_once {
        let tg_client = Client::builder().timeout(Duration::from_secs(30)).build()?;
        let tg_opt = if dry_run {
            None
        } else {
            let token = env::var("TELEGRAM_JOB_TOKEN")
                .or_else(|_| env::var("TELEGRAM_BOT_TOKEN"))
                .expect("TELEGRAM_JOB_TOKEN (ou TELEGRAM_BOT_TOKEN) manquant dans .env");
            let chat_id =
                env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");
            Some((format!("https://api.telegram.org/bot{}", token), chat_id))
        };

        let tg_ref = tg_opt
            .as_ref()
            .map(|(url, chat_id)| (&tg_client, url.as_str(), chat_id.as_str()));

        let summary = run_scan_cycle(&ctx, &db, tg_ref, dry_run).await?;
        let stats = db.get_stats()?;
        println!(
            "Scan terminé : {} collectée(s), {} nouvelle(s) enregistrée(s), {} sélectionnée(s) (score >= {}). Base totale : {} offre(s).",
            summary.collected,
            summary.new_inserted,
            summary.notified,
            get_min_score(),
            stats.total
        );
        return Ok(());
    }

    let token = env::var("TELEGRAM_JOB_TOKEN")
        .or_else(|_| env::var("TELEGRAM_BOT_TOKEN"))
        .expect("TELEGRAM_JOB_TOKEN (ou TELEGRAM_BOT_TOKEN) manquant dans .env");
    let allowed_chat_id_num: i64 = env::var("TELEGRAM_CHAT_ID")
        .expect("TELEGRAM_CHAT_ID manquant dans .env")
        .trim()
        .parse()
        .expect("TELEGRAM_CHAT_ID doit être un entier i64 valide");
    let allowed_user_id: Option<i64> = env::var("TELEGRAM_USER_ID")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<i64>()
                .expect("TELEGRAM_USER_ID doit être un entier i64 valide")
        });
    let allowed_chat_id = allowed_chat_id_num.to_string();

    let tg_client = Client::builder().timeout(Duration::from_secs(45)).build()?;
    let tg_url = format!("https://api.telegram.org/bot{}", token);
    let workspace_dir = agent_common::resolve_workspace_dir();
    agent_common::install_rustls_crypto_provider();
    let ats_notified_states: Arc<Mutex<HashSet<(String, String)>>> =
        Arc::new(Mutex::new(HashSet::new()));
    let ats_otp_in_flight: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

    println!(
        "job_agent actif sur Telegram (veille automatique à 08h00 et 17h00, filtre user_id : {}, worker ATS : {}).",
        allowed_user_id.is_some(),
        if AtsWorkerConfig::is_configured(&workspace_dir) {
            "actif"
        } else {
            "non configuré"
        }
    );

    // Tâche de fond légère : surveillance toutes les 10 s de `RX_ATS_WORKER_URL/jobs/status`
    {
        let notified_bg = Arc::clone(&ats_notified_states);
        let otp_bg = Arc::clone(&ats_otp_in_flight);
        let ws_bg = workspace_dir.clone();
        let ja_bg = ctx.base_dir.clone();
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let chat_id_bg = allowed_chat_id.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(ATS_WORKER_POLL_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                tick_ats_worker_monitor(
                    &notified_bg,
                    &otp_bg,
                    &ws_bg,
                    &ja_bg,
                    &client_bg,
                    &tg_url_bg,
                    &chat_id_bg,
                )
                .await;
            }
        });
    }

    let mut offset: i64 = 0;
    let mut last_auto_slot = String::new();

    loop {
        // Déclenchement automatique à 08h00 et 17h00 (heure locale)
        let now = Local::now();
        let hour = now.hour();
        let minute = now.minute();
        if (hour == 8 || hour == 17) && minute == 0 {
            let slot = format!("{}-{:02}", now.format("%Y-%m-%d"), hour);
            if slot != last_auto_slot {
                last_auto_slot = slot;
                if let Ok(fresh_ctx) = context::load_context()
                    && let Ok(summary) = run_scan_cycle(
                        &fresh_ctx,
                        &db,
                        Some((&tg_client, &tg_url, &allowed_chat_id)),
                        false,
                    )
                    .await
                    && summary.notified > 0
                {
                    let recap = format!(
                        "📊 Veille automatique ({:02}h00) : {} offre(s) collectée(s), {} nouvelle(s), {} alerte(s), {} traitée(s) en mode auto.",
                        hour,
                        summary.collected,
                        summary.new_inserted,
                        summary.notified,
                        summary.auto_processed
                    );
                    send_tg_message(&tg_client, &tg_url, &allowed_chat_id, &recap, None).await;
                }
            }
        }

        let res = tg_client
            .get(format!("{}/getUpdates", tg_url))
            .query(&[("timeout", "25"), ("offset", &offset.to_string())])
            .send()
            .await;

        let updates: Value = match res {
            Ok(r) if r.status().is_success() => match r.json().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "[telegram] Erreur décodage getUpdates ({}), pause 2s.",
                        sanitize_reqwest_error(&e)
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
            Ok(r) => {
                eprintln!(
                    "[telegram] Erreur HTTP getUpdates (HTTP {}), pause 3s.",
                    r.status().as_u16()
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
            Err(e) => {
                eprintln!(
                    "[telegram] Erreur réseau getUpdates ({}), pause 3s.",
                    sanitize_reqwest_error(&e)
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };

        if let Some(results) = updates["result"].as_array() {
            for update in results {
                if let Some(id) = update["update_id"].as_i64() {
                    offset = id + 1;
                }

                // 1. Messages entrants (validation numérique stricte i64 chat_id + user_id)
                if let Some(msg) = update.get("message") {
                    if !is_authorized_message(msg, allowed_chat_id_num, allowed_user_id) {
                        eprintln!(
                            "[auth] Message refusé (chat_id={:?}, user_id={:?})",
                            msg["chat"]["id"].as_i64(),
                            msg["from"]["id"].as_i64()
                        );
                        continue;
                    }
                    let Some(text) = msg["text"].as_str().map(str::trim) else {
                        continue;
                    };

                    match text {
                        "/start" | "/menu" | "/help" => {
                            let (body, markup) = build_main_menu_view(&db, get_min_score());
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                &body,
                                Some(markup),
                            )
                            .await;
                        }
                        _ if text.starts_with("/generate") => {
                            let arg = text
                                .trim_start_matches("/generate")
                                .trim()
                                .trim_start_matches('#');
                            if arg.is_empty() {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    &allowed_chat_id,
                                    "Usage : /generate <id> (ex. /generate 6 — utilise /offres pour voir les #ID).",
                                    None,
                                )
                                .await;
                            } else {
                                let found = if let Ok(row_id) = arg.parse::<i64>() {
                                    db.get_offer_by_id(row_id).ok().flatten()
                                } else {
                                    db.get_by_id(arg).ok().flatten()
                                };
                                match found {
                                    Some(job) => {
                                        let fresh_ctx =
                                            context::load_context().unwrap_or_else(|_| ctx.clone());
                                        run_pdf_pipeline_and_notify(
                                            &fresh_ctx,
                                            &db,
                                            &job,
                                            &tg_client,
                                            &tg_url,
                                            &allowed_chat_id,
                                        )
                                        .await;
                                    }
                                    None => {
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            &allowed_chat_id,
                                            &format!("Offre '{}' introuvable dans jobs.db.", arg),
                                            None,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                        "/offres" => {
                            let (body, markup) = build_offers_dashboard(&db, get_min_score());
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                &body,
                                Some(markup),
                            )
                            .await;
                        }
                        _ if text == "/apply_portals" || text.starts_with("/apply_portals ") => {
                            let requested = text
                                .strip_prefix("/apply_portals")
                                .unwrap_or("")
                                .trim()
                                .parse::<usize>()
                                .unwrap_or(DEFAULT_APPLY_PORTALS_COUNT)
                                .clamp(1, 10);
                            let min_sc = get_min_score();
                            let candidates = db
                                .list_best_ats_candidates(min_sc, requested)
                                .unwrap_or_default();
                            let ws_c = workspace_dir.clone();
                            let ja_c = ctx.base_dir.clone();
                            let client_c = tg_client.clone();
                            let tg_url_c = tg_url.clone();
                            let chat_c = allowed_chat_id.clone();
                            tokio::spawn(async move {
                                run_apply_portals_session(
                                    candidates, min_sc, ws_c, ja_c, client_c, tg_url_c, chat_c,
                                )
                                .await;
                            });
                        }
                        "/options" => {
                            let (body, markup) =
                                build_options_view(&db, &ctx.base_dir.join("output"));
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                &body,
                                Some(markup),
                            )
                            .await;
                        }
                        "/keywords" => {
                            let fresh_ctx = context::load_context().unwrap_or_else(|_| ctx.clone());
                            let (body, markup) = build_keywords_view(&fresh_ctx);
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                &body,
                                Some(markup),
                            )
                            .await;
                        }
                        "/stats" => {
                            let (body, markup) = build_stats_view(&db);
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                &body,
                                Some(markup),
                            )
                            .await;
                        }
                        "/scan" => {
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                "🔎 Veille en cours (collecte + déduplication SQLite + scoring IA)...",
                                None,
                            )
                            .await;

                            let fresh_ctx = context::load_context().unwrap_or_else(|_| ctx.clone());
                            match run_scan_cycle(
                                &fresh_ctx,
                                &db,
                                Some((&tg_client, &tg_url, &allowed_chat_id)),
                                false,
                            )
                            .await
                            {
                                Ok(summary) => {
                                    let recap = format!(
                                        "✅ Scan terminé : {} offre(s) collectée(s), {} nouvelle(s), {} alerte(s), {} traitée(s) en mode auto (seuil >= {}/100).",
                                        summary.collected,
                                        summary.new_inserted,
                                        summary.notified,
                                        summary.auto_processed,
                                        get_min_score()
                                    );
                                    send_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                        &recap,
                                        None,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    send_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                        &format!("❌ Erreur pendant le scan : {}", e),
                                        None,
                                    )
                                    .await;
                                }
                            }
                        }
                        _ => {}
                    }
                }

                // 2. Boutons interactifs (validation numérique stricte i64 chat_id + user_id)
                if let Some(cb) = update.get("callback_query") {
                    if !is_authorized_callback(cb, allowed_chat_id_num, allowed_user_id) {
                        eprintln!(
                            "[auth] Callback refusé (chat_id={:?}, user_id={:?})",
                            cb["message"]["chat"]["id"].as_i64(),
                            cb["from"]["id"].as_i64()
                        );
                        continue;
                    }

                    let cb_id = cb["id"].as_str().unwrap_or("");
                    let data = cb["data"].as_str().unwrap_or("");
                    let message_id = cb["message"]["message_id"].as_i64().unwrap_or(0);

                    if let Err(e) = tg_client
                        .post(format!("{}/answerCallbackQuery", tg_url))
                        .json(&json!({ "callback_query_id": cb_id }))
                        .send()
                        .await
                    {
                        eprintln!(
                            "[telegram] Erreur answerCallbackQuery ({}).",
                            sanitize_reqwest_error(&e)
                        );
                    }

                    if data == "menu:main" {
                        let (body, markup) = build_main_menu_view(&db, get_min_score());
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:apply_portals" {
                        let min_sc = get_min_score();
                        let candidates = db
                            .list_best_ats_candidates(min_sc, DEFAULT_APPLY_PORTALS_COUNT)
                            .unwrap_or_default();
                        let ws_c = workspace_dir.clone();
                        let ja_c = ctx.base_dir.clone();
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let chat_c = allowed_chat_id.clone();
                        tokio::spawn(async move {
                            run_apply_portals_session(
                                candidates, min_sc, ws_c, ja_c, client_c, tg_url_c, chat_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if let Some(rest) = data.strip_prefix("ats:") {
                        if let Some((ats_action, ats_job_id)) = rest.split_once(':') {
                            let reply = match AtsWorkerConfig::load_from_workspace(&workspace_dir) {
                                Ok(cfg) => match ats_action {
                                    "resume" => {
                                        match ats_worker::resume_job(&cfg, ats_job_id).await {
                                            Ok(ok_txt) => {
                                                let mut guard = ats_notified_states
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                guard.remove(&(
                                                    ats_job_id.to_string(),
                                                    "needs_human_captcha".to_string(),
                                                ));
                                                format!(
                                                    "▶️ Reprise demandée au worker ATS pour `{}` ({}).\n🕒 {}",
                                                    ats_job_id,
                                                    ok_txt,
                                                    now_hms()
                                                )
                                            }
                                            Err(e) => format!(
                                                "❌ Échec reprise `{}` : {}\n🕒 {}",
                                                ats_job_id,
                                                e,
                                                now_hms()
                                            ),
                                        }
                                    }
                                    "submit" => {
                                        match ats_worker::submit_job(&cfg, ats_job_id).await {
                                            Ok(ok_txt) => format!(
                                                "✅ Soumission finale déclenchée pour `{}` ({}).\n🕒 {}",
                                                ats_job_id,
                                                ok_txt,
                                                now_hms()
                                            ),
                                            Err(e) => format!(
                                                "❌ Échec soumission `{}` : {}\n🕒 {}",
                                                ats_job_id,
                                                e,
                                                now_hms()
                                            ),
                                        }
                                    }
                                    "cancel" => {
                                        match ats_worker::cancel_job(&cfg, ats_job_id).await {
                                            Ok(ok_txt) => format!(
                                                "⏭️ Offre ATS `{}` annulée ({}).\n🕒 {}",
                                                ats_job_id,
                                                ok_txt,
                                                now_hms()
                                            ),
                                            Err(e) => format!(
                                                "❌ Échec annulation `{}` : {}\n🕒 {}",
                                                ats_job_id,
                                                e,
                                                now_hms()
                                            ),
                                        }
                                    }
                                    _ => "Action ATS inconnue.".to_string(),
                                },
                                Err(e) => format!("❌ Worker ATS non configuré : {}", e),
                            };
                            send_tg_message(&tg_client, &tg_url, &allowed_chat_id, &reply, None)
                                .await;
                        }
                        continue;
                    }

                    if data == "menu:stats" {
                        let (body, markup) = build_stats_view(&db);
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:options" || data.starts_with("opt:") {
                        match data {
                            "opt:toggle_auto" => {
                                let cur = db.get_agent_settings().unwrap_or_default();
                                let _ = db.set_auto_apply_enabled(!cur.auto_apply_enabled);
                            }
                            "opt:score:-5" => {
                                let _ = db.adjust_auto_apply_min_score(-5);
                            }
                            "opt:score:+5" => {
                                let _ = db.adjust_auto_apply_min_score(5);
                            }
                            "opt:limit:-1" => {
                                let _ = db.adjust_auto_apply_daily_limit(-1);
                            }
                            "opt:limit:+1" => {
                                let _ = db.adjust_auto_apply_daily_limit(1);
                            }
                            "opt:cycle_channel" => {
                                let _ = db.cycle_enabled_channels();
                            }
                            _ => {}
                        }
                        let (body, markup) = build_options_view(&db, &ctx.base_dir.join("output"));
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:keywords" {
                        let fresh_ctx = context::load_context().unwrap_or_else(|_| ctx.clone());
                        let (body, markup) = build_keywords_view(&fresh_ctx);
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:scan" {
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &format!(
                                "🔎 Veille en cours (collecte + déduplication SQLite + scoring IA)...\n\n🕒 {}",
                                now_hms()
                            ),
                            Some(json!({
                                "inline_keyboard": [[
                                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                ]]
                            })),
                        )
                        .await;

                        let fresh_ctx = context::load_context().unwrap_or_else(|_| ctx.clone());
                        let recap = match run_scan_cycle(
                            &fresh_ctx,
                            &db,
                            Some((&tg_client, &tg_url, &allowed_chat_id)),
                            false,
                        )
                        .await
                        {
                            Ok(summary) => format!(
                                "✅ Scan terminé : {} offre(s) collectée(s), {} nouvelle(s), {} alerte(s), {} auto (seuil >= {}/100).\n\n🕒 Mis à jour : {}",
                                summary.collected,
                                summary.new_inserted,
                                summary.notified,
                                summary.auto_processed,
                                get_min_score(),
                                now_hms()
                            ),
                            Err(e) => {
                                format!("❌ Erreur pendant le scan : {}\n\n🕒 {}", e, now_hms())
                            }
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &recap,
                            Some(json!({
                                "inline_keyboard": [
                                    [
                                        { "text": "📋 Consulter /offres", "callback_data": "offers:menu" },
                                        { "text": "🔄 Relancer un scan", "callback_data": "menu:scan" }
                                    ],
                                    [
                                        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                    ]
                                ]
                            })),
                        )
                        .await;
                        continue;
                    }

                    if data == "offers:menu" {
                        let (body, markup) = build_offers_dashboard(&db, get_min_score());
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "offers:valid" || data.starts_with("offers:valid:") {
                        let page = data
                            .strip_prefix("offers:valid:")
                            .and_then(|p| p.parse::<usize>().ok())
                            .unwrap_or(0);
                        let min_score = get_min_score();
                        let offers = db
                            .get_valid_offers(min_score as i64, 100)
                            .unwrap_or_default();
                        let heading = format!("✅ Offres validées (score >= {}/100)", min_score);
                        let (body, markup) =
                            build_offers_list_view(&heading, &offers, "valid", page);
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "offers:rejected" || data.starts_with("offers:rejected:") {
                        let page = data
                            .strip_prefix("offers:rejected:")
                            .and_then(|p| p.parse::<usize>().ok())
                            .unwrap_or(0);
                        let min_score = get_min_score();
                        let offers = db
                            .get_rejected_offers(min_score as i64, 100)
                            .unwrap_or_default();
                        let heading = format!("❌ Offres écartées (score < {}/100)", min_score);
                        let (body, markup) =
                            build_offers_list_view(&heading, &offers, "rejected", page);
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if let Some(rest) = data.strip_prefix("offer_open:") {
                        let mut parts = rest.split(':');
                        let row_id = parts.next().and_then(|s| s.parse::<i64>().ok());
                        let origin = parts.next().unwrap_or("valid");
                        let page = parts
                            .next()
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(0);

                        if let Some(id_num) = row_id
                            && let Ok(Some(job)) = db.get_offer_by_id(id_num)
                        {
                            let body = build_offer_detail_text(&job, None);
                            edit_tg_message(
                                &tg_client,
                                &tg_url,
                                &allowed_chat_id,
                                message_id,
                                &body,
                                Some(job_inline_keyboard(&job, Some(origin), page)),
                            )
                            .await;
                            continue;
                        }

                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            &allowed_chat_id,
                            message_id,
                            &format!("Offre introuvable dans la base locale.\n\n🕒 {}", now_hms()),
                            Some(json!({
                                "inline_keyboard": [[
                                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                ]]
                            })),
                        )
                        .await;
                        continue;
                    }

                    if let Some((action, rest)) = data.split_once(':') {
                        let mut parts = rest.split(':');
                        let job_id = parts.next().unwrap_or(rest);
                        let origin_opt = match parts.next() {
                            Some("alert") | None => None,
                            Some(o) => Some(o),
                        };
                        let page = parts
                            .next()
                            .and_then(|p| p.parse::<usize>().ok())
                            .unwrap_or(0);

                        match action {
                            "apply" => match db.get_by_id(job_id) {
                                Ok(Some(job)) => {
                                    let fresh_ctx =
                                        context::load_context().unwrap_or_else(|_| ctx.clone());
                                    run_pdf_pipeline_and_notify(
                                        &fresh_ctx,
                                        &db,
                                        &job,
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                    )
                                    .await;
                                }
                                _ => {
                                    send_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                        "Offre introuvable dans la base locale.",
                                        None,
                                    )
                                    .await;
                                }
                            },
                            "save" => {
                                let _ = db.update_status(job_id, "sauvegardee");
                                if let Ok(Some(job)) = db.get_by_id(job_id) {
                                    let body = build_offer_detail_text(
                                        &job,
                                        Some("💾 Statut mis à jour : sauvegardée dans SQLite."),
                                    );
                                    edit_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                        message_id,
                                        &body,
                                        Some(job_inline_keyboard(&job, origin_opt, page)),
                                    )
                                    .await;
                                }
                            }
                            "ignore" => {
                                let _ = db.update_status(job_id, "ignoree");
                                if let Ok(Some(job)) = db.get_by_id(job_id) {
                                    let body = build_offer_detail_text(
                                        &job,
                                        Some(
                                            "🗑️ Statut mis à jour : ignorée (ne sera plus proposée).",
                                        ),
                                    );
                                    edit_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        &allowed_chat_id,
                                        message_id,
                                        &body,
                                        Some(job_inline_keyboard(&job, origin_opt, page)),
                                    )
                                    .await;
                                }
                            }
                            "detail" => {
                                match db.get_by_id(job_id) {
                                    Ok(Some(job)) => {
                                        let fresh_ctx =
                                            context::load_context().unwrap_or_else(|_| ctx.clone());
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            &allowed_chat_id,
                                            &format!(
                                                "🔍 Analyse ATS en cours pour [#{}] {}...",
                                                job.row_id, job.title
                                            ),
                                            None,
                                        )
                                        .await;
                                        let reply =
                                            match pdf_gen::analyser_offre(&job, &fresh_ctx.profil)
                                                .await
                                            {
                                                Ok(a) => format!(
                                                    "🔍 Analyse ATS — [#{}] {} ({})\n\
                                             Score : {}/100 | Langue : {} | Statut : {}\n\
                                             Lieu : {} | Salaire : {}\n\n\
                                             🏷️ Mots-clés ATS ({}) :\n{}\n\n\
                                             📌 Exigences clés :\n• {}\n\n\
                                             🎯 Angle recommandé :\n{}\n\n\
                                             Lien : {}",
                                                    job.row_id,
                                                    job.title,
                                                    job.company,
                                                    job.score,
                                                    a.langue.to_uppercase(),
                                                    job.status,
                                                    job.location,
                                                    job.salary,
                                                    a.mots_cles_ats.len(),
                                                    a.mots_cles_ats.join(", "),
                                                    a.exigences_cles.join("\n• "),
                                                    a.angle_recommande,
                                                    job.url
                                                ),
                                                Err(e) => format!("❌ Erreur analyse ATS : {}", e),
                                            };
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            &allowed_chat_id,
                                            &reply,
                                            None,
                                        )
                                        .await;
                                    }
                                    _ => {
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            &allowed_chat_id,
                                            "Offre introuvable dans la base locale.",
                                            None,
                                        )
                                        .await;
                                    }
                                }
                            }
                            _ => {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    &allowed_chat_id,
                                    "Action inconnue.",
                                    None,
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_message_and_callback_require_exact_i64_chat_and_user() {
        let msg = json!({
            "chat": { "id": 555_i64 },
            "from": { "id": 777_i64 }
        });
        assert!(is_authorized_message(&msg, 555, None));
        assert!(is_authorized_message(&msg, 555, Some(777)));
        assert!(!is_authorized_message(&msg, 555, Some(888)));
        assert!(!is_authorized_message(&msg, 444, Some(777)));

        let cb = json!({
            "id": "cb42",
            "from": { "id": 777_i64 },
            "message": { "message_id": 10_i64, "chat": { "id": 555_i64 } }
        });
        assert!(is_authorized_callback(&cb, 555, None));
        assert!(is_authorized_callback(&cb, 555, Some(777)));
        assert!(!is_authorized_callback(&cb, 555, Some(999)));
        assert!(!is_authorized_callback(&cb, 111, Some(777)));
    }

    #[test]
    fn offer_generation_lock_prevents_concurrent_and_rapid_double_clicks() {
        let reg: &'static OfferGenerationRegistry =
            Box::leak(Box::new(OfferGenerationRegistry::new()));

        // 1. Verrou en cours : interdit une seconde acquisition concurrente pour le même offer_id
        let guard1 = reg
            .try_acquire(53, Duration::ZERO)
            .expect("première acquisition doit réussir");
        assert!(reg.try_acquire(53, Duration::ZERO).is_none());
        // Un autre offer_id reste autorisé en parallèle
        let guard_other = reg
            .try_acquire(54, Duration::ZERO)
            .expect("autre offre autorisée");
        drop(guard_other);
        drop(guard1);

        // 2. Après libération (sans debounce), réacquisition possible ; avec debounce, double-clic filtré
        let guard2 = reg
            .try_acquire(53, Duration::from_secs(10))
            .expect("réacquisition avec debounce");
        drop(guard2);
        assert!(
            reg.try_acquire(53, Duration::from_secs(10)).is_none(),
            "double-clic dans la fenêtre de debounce doit être ignoré"
        );
    }

    #[test]
    fn offer_generation_lock_deduplicates_concurrent_threads_for_same_offer() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let reg: &'static OfferGenerationRegistry =
            Box::leak(Box::new(OfferGenerationRegistry::new()));
        let threads = 8usize;
        let start_barrier = Arc::new(Barrier::new(threads));
        let hold_barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let sb = Arc::clone(&start_barrier);
            let hb = Arc::clone(&hold_barrier);
            handles.push(thread::spawn(move || {
                sb.wait();
                let guard = reg.try_acquire(53, Duration::from_secs(10));
                let won = guard.is_some();
                // Maintient le verrou jusqu'à ce que tous les threads aient tenté l'acquisition
                hb.wait();
                drop(guard);
                won
            }));
        }

        let winners: usize = handles
            .into_iter()
            .map(|h| usize::from(h.join().expect("thread join")))
            .sum();
        assert_eq!(
            winners, 1,
            "exactement un seul clic concurrent doit obtenir le verrou pour l'offre #53"
        );
    }

    #[test]
    fn format_auto_apply_summary_contains_all_required_fields() {
        let job = JobRecord {
            row_id: 53,
            id: "offer_53".to_string(),
            source: "Jobillico".to_string(),
            title: "Analyste SOC Junior".to_string(),
            company: "NordSecure Conseil".to_string(),
            location: "Longueuil, QC".to_string(),
            salary: "72 000 $".to_string(),
            published_at: "2026-12-14".to_string(),
            url: "https://example.invalid/job/53".to_string(),
            description: "Triage SIEM et Active Directory".to_string(),
            score: 88,
            score_reason: "Très bon alignement".to_string(),
            matched_skills: "SIEM, Active Directory".to_string(),
            missing_skills: String::new(),
            status: db::STATUS_AUTO_EMAIL.to_string(),
            notified: false,
        };
        let ats = vec![
            "SIEM".to_string(),
            "Active Directory".to_string(),
            "Incident Response".to_string(),
        ];
        let msg = format_auto_apply_summary(
            &job,
            &ats,
            "email_only (prêt envoi courriel)",
            db::STATUS_AUTO_EMAIL,
            "CV_Candidat_53.pdf",
            "Lettre_Candidat_53.pdf",
            r"C:\Agents\job_agent\output",
            "2026-12-14 08:05:12",
        );

        assert!(msg.contains("Analyste SOC Junior"));
        assert!(msg.contains("NordSecure Conseil"));
        assert!(msg.contains("88/100"));
        assert!(msg.contains("SIEM, Active Directory, Incident Response"));
        assert!(msg.contains("email_only (prêt envoi courriel)"));
        assert!(msg.contains(db::STATUS_AUTO_EMAIL));
        assert!(msg.contains("CV_Candidat_53.pdf"));
        assert!(msg.contains("Lettre_Candidat_53.pdf"));
        assert!(msg.contains(r"C:\Agents\job_agent\output"));
        assert!(msg.contains("2026-12-14 08:05:12"));
    }
}
