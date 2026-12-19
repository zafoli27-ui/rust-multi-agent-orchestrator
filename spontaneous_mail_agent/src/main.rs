//! # spontaneous_mail_agent
//!
//! 4e agent 100 % Rust du workspace `C:\Agents` dédié aux candidatures spontanées par courriel
//! via Gmail SMTP/IMAP (`rustls` uniquement — zéro OpenSSL), prospection autonome Montréal/Québec
//! (`/hunt` + veille planifiée), fouille web SSRF-safe avec redirections (<= 4 sauts),
//! détection automatique FR/EN, classement `portal_only` (ATS), rédaction « Zéro AI Slop » via
//! `ollama_client` (`qwen4-agent:stable` RX 7900 XT + repli local ROG), validation DNS MX réelle
//! (`hickory-resolver`), file d'envoi progressive (`approved`) respectant warm-up et quota quotidien,
//! base SQLite dédiée (`spontaneous_mail_agent/data/spontaneous.db`) et contrôle complet sur
//! Telegram (`editMessageText` + `answerCallbackQuery`, sans jamais supprimer l'historique).
//!
//! ## Variables `.env` requises
//! - `SPONTANEOUS_BOT_TOKEN` *(repli `TELEGRAM_SPONTANEOUS_TOKEN`)* : jeton du bot Telegram.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique (`i64`) du chat autorisé.
//! - `TELEGRAM_USER_ID` *(optionnel, recommandé)* : identifiant numérique (`i64`) de l'utilisateur (`from.id`).
//! - `GMAIL_USER` : adresse Gmail expéditrice.
//! - `GMAIL_APP_PASSWORD` : mot de passe d'application Gmail (les espaces éventuels sont retirés).
//! - `SMTP_HOST` *(défaut `smtp.gmail.com`)*, `SMTP_PORT` *(défaut `465`)*.
//! - `IMAP_HOST` *(défaut `imap.gmail.com`)*, `IMAP_PORT` *(défaut `993`)*.
//! - `SPONTANEOUS_DAILY_LIMIT` *(optionnel, défaut `5`)*, `SPONTANEOUS_CV_PATH_FR`, `SPONTANEOUS_CV_PATH_EN` et `SPONTANEOUS_CV_PATH` *(optionnels)*.
//! - `SEARXNG_URL` *(optionnel, prioritaire)* et `BRAVE_SEARCH_API_KEY` *(optionnel, secondaire)* pour la recherche multi-sources.
//! - `RX_ATS_WORKER_URL`, `RX_WORKER_TOKEN`, `RX_NOVNC_URL` *(optionnels)* pour le worker navigateur ATS isolé sur la tour RX.
//! - `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_FALLBACK_URL`, `OLLAMA_FALLBACK_MODEL`, `OLLAMA_NUM_CTX`.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` et `from.id` (messages et `callback_query`).
//! - Interdiction stricte d'afficher ou logger les secrets `.env` (tokens, mots de passe, URLs Telegram).
//! - Garde-fou SSRF bloquant localhost, RFC1918, CGNAT et métadonnées cloud à chaque saut HTTP.
//! - Encapsulation `<untrusted_external_data>` de tout courriel entrant IMAP (zéro exécution d'action).

mod ats_worker;
mod db;
mod discovery;
mod drafting;
mod mail;

use ats_worker::AtsWorkerConfig;
use chrono::{Local, Timelike};
use db::{
    NewProspect, Prospect, STATUS_BOUNCED, STATUS_DISCOVERED, STATUS_DRAFTED, STATUS_IGNORED,
    STATUS_REPLIED, SpontaneousDb, SpontaneousSettings,
};
use discovery::{AUTOPILOT_SECTORS, DomainInspectionOutcome, HuntReport};
use mail::{EmailCategory, MailConfig};
use reqwest::Client;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const IMAP_POLL_INTERVAL_SECS: u64 = 300;
const APPROVED_QUEUE_POLL_SECS: u64 = 60;
const ATS_WORKER_POLL_INTERVAL_SECS: u64 = 10;
const AUTO_HUNT_CHECK_INTERVAL_SECS: u64 = 1800;
const DEFAULT_HUNT_COUNT: usize = 5;
const DEFAULT_APPLY_PORTALS_COUNT: usize = 3;

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

fn today_ymd() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// Résout le dossier racine du workspace `C:\Agents` de manière portable.
fn resolve_workspace_dir() -> PathBuf {
    if let Ok(exe_path) = env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        if let Some(target_dir) = exe_dir.parent()
            && let Some(root_dir) = target_dir.parent()
            && (root_dir.join(".env").exists() || root_dir.join("Cargo.toml").exists())
        {
            return root_dir.to_path_buf();
        }
        if exe_dir.join(".env").exists() {
            return exe_dir.to_path_buf();
        }
    }
    let default_root = PathBuf::from("C:/Agents");
    if default_root.exists() {
        return default_root;
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Charge `.env` avec surcharge (`from_path_override`) pour toujours refléter la configuration à jour.
fn load_env_files(workspace_dir: &Path) {
    let candidates = [
        workspace_dir.join(".env"),
        PathBuf::from(".env"),
        PathBuf::from("C:/Agents/.env"),
        PathBuf::from("../.env"),
    ];
    for path in candidates {
        if path.exists() && dotenvy::from_path_override(&path).is_ok() {
            return;
        }
    }
    dotenvy::dotenv().ok();
}

/// Retourne une description sanitisée d'une erreur `reqwest` sans jamais exposer le token Telegram.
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

/// Validation numérique stricte (`i64`) d'un message Telegram (`chat.id` + `from.id`).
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
    chat_id: i64,
    text: &str,
    reply_markup: Option<Value>,
) {
    let mut payload = json!({
        "chat_id": chat_id,
        "text": text
    });
    if let Some(m) = reply_markup {
        payload["reply_markup"] = m;
    }
    match client
        .post(format!("{}/sendMessage", tg_url))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => eprintln!(
            "[telegram] sendMessage refusé (HTTP {}).",
            r.status().as_u16()
        ),
        Err(e) => eprintln!(
            "[telegram] Erreur sendMessage ({}).",
            sanitize_reqwest_error(&e)
        ),
    }
}

async fn edit_tg_message(
    client: &Client,
    tg_url: &str,
    chat_id: i64,
    message_id: i64,
    text: &str,
    reply_markup: Option<Value>,
) {
    let mut payload = json!({
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text
    });
    if let Some(m) = reply_markup {
        payload["reply_markup"] = m;
    }
    match client
        .post(format!("{}/editMessageText", tg_url))
        .json(&payload)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => eprintln!(
            "[telegram] editMessageText refusé (HTTP {}).",
            r.status().as_u16()
        ),
        Err(e) => eprintln!(
            "[telegram] Erreur editMessageText ({}).",
            sanitize_reqwest_error(&e)
        ),
    }
}

async fn send_tg_photo(
    client: &Client,
    tg_url: &str,
    chat_id: i64,
    photo_bytes: Vec<u8>,
    filename: &str,
    caption: &str,
    reply_markup: Option<Value>,
) {
    let part = reqwest::multipart::Part::bytes(photo_bytes)
        .file_name(filename.to_string())
        .mime_str("image/png")
        .unwrap_or_else(|_| reqwest::multipart::Part::bytes(Vec::new()));
    let mut form = reqwest::multipart::Form::new()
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

fn lang_badge(lang: &str) -> &'static str {
    if lang.eq_ignore_ascii_case("en") {
        "🇬🇧 EN"
    } else {
        "🇫🇷 FR"
    }
}

/// Formate la résolution d'un CV PDF avec le chemin complet et la source (env / cv/ / repli).
fn format_cv_resolution_display(res: Result<mail::ResolvedCvAttachment, String>) -> String {
    match res {
        Ok(cv) => format!(
            "✅ {} [{}] ({} Ko)\n   Chemin : {}",
            cv.attachment_filename,
            cv.source_label,
            cv.size_bytes / 1024,
            cv.path.display()
        ),
        Err(e) => format!("⚠️ {}", e),
    }
}

fn build_main_menu_view(db: &SpontaneousDb) -> (String, Value) {
    let stats = db.get_stats().unwrap_or_default();
    let settings = db.get_settings().unwrap_or_default();
    let sent_today = db.count_sent_on_date(&today_ymd()).unwrap_or(0);
    let auto_badge = if settings.auto_send_enabled {
        "🟢 ON"
    } else {
        "🔴 OFF (validation manuelle)"
    };
    let hunt_badge = if settings.auto_hunt_enabled {
        "🟢 ON (1/jour)"
    } else {
        "🔴 OFF"
    };

    let text = format!(
        "✉️ spontaneous_mail_agent — Menu principal\n\n\
         📊 Prospects SQLite : {} total | 📝 {} brouillon(s) | ✅ {} en file auto | 📤 {} envoyé(s)\n\
         🌐 Portails ATS (portal_only) : {} | 💬 Réponses : {} | ⚠️ Bounces : {} | 🗑️ Ignorés : {}\n\
         ⚙️ Auto-Envoi : {} | Veille autonome : {} | Quota : {}/{}\n\n\
         Commandes : /hunt [N], /hunt_posts [N], /apply_portals [N], /discover, /add, /queue, /options, /check_mail, /test_mail, /stats\n\
         🕒 Mis à jour : {}",
        stats.total,
        stats.drafted,
        stats.approved,
        stats.sent,
        stats.portal_only,
        stats.replied,
        stats.bounced,
        stats.ignored,
        auto_badge,
        hunt_badge,
        sent_today,
        settings.daily_limit,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": "🎯 Chasse complète (/hunt)", "callback_data": "menu:hunt" },
                { "text": "🔍 Posts LinkedIn (/hunt_posts)", "callback_data": "menu:hunt_posts" }
            ],
            [
                { "text": "🌐 Postuler portails (/apply_portals)", "callback_data": "menu:apply_portals" }
            ],
            [
                { "text": "📬 File d'attente", "callback_data": "menu:queue" },
                { "text": "⚙️ Options", "callback_data": "menu:options" }
            ],
            [
                { "text": "📥 Vérifier IMAP", "callback_data": "menu:check_mail" },
                { "text": "📊 Statistiques", "callback_data": "menu:stats" }
            ],
            [
                { "text": "🧪 Test SMTP/IMAP", "callback_data": "menu:test_mail" },
                { "text": "🔄 Actualiser", "callback_data": "menu:main" }
            ]
        ]
    });

    (text, markup)
}

fn build_options_view(db: &SpontaneousDb, workspace_dir: &Path) -> (String, Value) {
    let settings = db.get_settings().unwrap_or_default();
    let sent_today = db.count_sent_on_date(&today_ymd()).unwrap_or(0);
    let auto_badge = if settings.auto_send_enabled {
        "🟢 ON"
    } else {
        "🔴 OFF"
    };
    let toggle_label = if settings.auto_send_enabled {
        "🟢 Auto-Envoi : ON (Passer OFF)"
    } else {
        "🔴 Auto-Envoi : OFF (Passer ON)"
    };
    let hunt_badge = if settings.auto_hunt_enabled {
        "🟢 ON (1 session autonome / jour)"
    } else {
        "🔴 OFF"
    };
    let hunt_toggle_label = if settings.auto_hunt_enabled {
        "🟢 Veille autonome planifiée : ON (Passer OFF)"
    } else {
        "🔴 Veille autonome planifiée : OFF (Passer ON)"
    };
    let next_sector = AUTOPILOT_SECTORS[settings.auto_hunt_sector_idx % AUTOPILOT_SECTORS.len()];
    let last_hunt = if settings.auto_hunt_last_date.is_empty() {
        "jamais".to_string()
    } else {
        settings.auto_hunt_last_date.clone()
    };
    let cv_fr_label = format_cv_resolution_display(mail::resolve_cv_attachment_for_language(
        workspace_dir,
        "fr",
    ));
    let cv_en_label = format_cv_resolution_display(mail::resolve_cv_attachment_for_language(
        workspace_dir,
        "en",
    ));
    let highlights_label = if drafting::load_profile_highlights(workspace_dir).is_some() {
        "✅ profile_highlights.json actif"
    } else {
        "ℹ️ cv_master.json uniquement"
    };

    let text = format!(
        "⚙️ spontaneous_mail_agent — Options (SQLite)\n\n\
         • Auto-Envoi : {}\n\
         • Veille autonome planifiée : {}\n\
         • Prochain secteur /hunt : {}\n\
         • Dernière chasse auto : {}\n\
         • Plafond quotidien : {}/{} aujourd'hui\n\
         • Warm-Up délai : {}–{} min entre 2 envois\n\
         • Pièce jointe CV FR : {}\n\
         • Pièce jointe CV EN : {}\n\
         • Profil rédactionnel : {}\n\n\
         Mode Auto-Envoi OFF = aperçu complet + bouton [Approuver & Mettre en file].\n\
         Mode Auto-Envoi ON = mise en file progressive automatique (délai {}–{} min).\n\n\
         🕒 Mis à jour : {}",
        auto_badge,
        hunt_badge,
        next_sector,
        last_hunt,
        sent_today,
        settings.daily_limit,
        settings.min_delay_mins,
        settings.max_delay_mins,
        cv_fr_label,
        cv_en_label,
        highlights_label,
        settings.min_delay_mins,
        settings.max_delay_mins,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": toggle_label, "callback_data": "opt:toggle_auto" }
            ],
            [
                { "text": hunt_toggle_label, "callback_data": "opt:toggle_hunt" }
            ],
            [
                { "text": "➖ Limite -1", "callback_data": "opt:limit:-1" },
                { "text": format!("📊 {}/jour", settings.daily_limit), "callback_data": "opt:refresh" },
                { "text": "➕ Limite +1", "callback_data": "opt:limit:+1" }
            ],
            [
                { "text": "🔄 Actualiser", "callback_data": "opt:refresh" },
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]
        ]
    });

    (text, markup)
}

fn build_stats_view(db: &SpontaneousDb) -> (String, Value) {
    let s = db.get_stats().unwrap_or_default();
    let settings = db.get_settings().unwrap_or_default();
    let sent_today = db.count_sent_on_date(&today_ymd()).unwrap_or(0);

    let text = format!(
        "📊 Statistiques spontaneous.db\n\n\
         • Total prospects : {}\n\
         • Découverts : {}\n\
         • Brouillons prêts : {}\n\
         • Approuvés (file d'envoi progressive) : {}\n\
         • Portails carrières uniquement (portal_only) : {}\n\
         • Envoyés : {} (aujourd'hui : {}/{})\n\
         • Réponses reçues : {}\n\
         • Bounces : {}\n\
         • Ignorés : {}\n\n\
         🕒 Mis à jour : {}",
        s.total,
        s.discovered,
        s.drafted,
        s.approved,
        s.portal_only,
        s.sent,
        sent_today,
        settings.daily_limit,
        s.replied,
        s.bounced,
        s.ignored,
        now_hms()
    );
    let markup = json!({
        "inline_keyboard": [[
            { "text": "🔄 Actualiser", "callback_data": "menu:stats" },
            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
        ]]
    });
    (text, markup)
}

fn build_queue_view(db: &SpontaneousDb) -> (String, Value) {
    let items = db.list_queue(10).unwrap_or_default();
    if items.is_empty() {
        let text = format!(
            "📬 File d'attente vide.\n\nUtilise `/hunt`, `/discover <mots_cles>` ou `/add <domaine_ou_email>` pour alimenter la file.\n\n🕒 Mis à jour : {}",
            now_hms()
        );
        let markup = json!({
            "inline_keyboard": [
                [
                    { "text": "🎯 Lancer /hunt", "callback_data": "menu:hunt" }
                ],
                [
                    { "text": "🔄 Actualiser", "callback_data": "menu:queue" },
                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                ]
            ]
        });
        return (text, markup);
    }

    let mut rows = Vec::new();
    for p in &items {
        let icon = match p.status.as_str() {
            "approved" => "⏳",
            "drafted" => "📝",
            _ => "🆕",
        };
        let label = format!(
            "{} #{} {} [{}]",
            icon,
            p.id,
            p.company,
            p.language.to_uppercase()
        );
        let short: String = label.chars().take(48).collect();
        rows.push(json!([{ "text": short, "callback_data": format!("prospect:open:{}", p.id) }]));
    }
    rows.push(json!([
        { "text": "🔄 Actualiser", "callback_data": "menu:queue" },
        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
    ]));

    let text = format!(
        "📬 File d'attente ({} prospect(s))\n⏳ = Approuvé (envoi progressif auto) | 📝 = Brouillon prêt\nSélectionne un prospect pour aperçu, approbation ou changement FR/EN :\n\n🕒 Mis à jour : {}",
        items.len(),
        now_hms()
    );
    (text, json!({ "inline_keyboard": rows }))
}

fn build_draft_preview(
    workspace_dir: &Path,
    prospect: &Prospect,
    cv_filename: &str,
    mx_note: &str,
) -> (String, Value) {
    let alt_lang = if prospect.language.eq_ignore_ascii_case("en") {
        "FR"
    } else {
        "EN"
    };
    let recruiter_line = if prospect.recruiter_name.trim().is_empty() {
        String::new()
    } else {
        format!("\n• Recruteur : {}", prospect.recruiter_name.trim())
    };
    let source_url_line = if prospect.source_url.trim().is_empty() {
        String::new()
    } else {
        format!("\n• Source exacte : {}", prospect.source_url.trim())
    };
    let context_line = if prospect.company_context.trim().is_empty() {
        String::new()
    } else {
        let short: String = prospect.company_context.chars().take(240).collect();
        let label = if prospect.source == "linkedin_post" || prospect.source == "direct_dork" {
            "Extrait annonce"
        } else {
            "Contexte site"
        };
        format!("\n• {} : {}", label, short)
    };
    let careers_line = if prospect.careers_url.trim().is_empty() {
        String::new()
    } else {
        format!("\n• Page carrières : {}", prospect.careers_url.trim())
    };
    let sig = drafting::build_workspace_signature(workspace_dir, None);
    let body_with_sig = if sig.trim().is_empty() {
        prospect.body.trim().to_string()
    } else {
        format!("{}\n\n{}", prospect.body.trim(), sig)
    };
    let text = format!(
        "✉️ Aperçu candidature (#{} — {})\n\n\
         • Entreprise : {} ({})\n\
         • Destinataire : {}{}\n\
         • Langue : {} | Secteur : {} | Source : {}\n\
         • DNS MX : {}\n\
         • Pièce jointe : {}{}{}{}\n\n\
         📌 Objet : {}\n\n\
         {}\n\n\
         🕒 Mis à jour : {}",
        prospect.id,
        prospect.status,
        prospect.company,
        prospect.domain,
        prospect.email,
        recruiter_line,
        lang_badge(&prospect.language),
        prospect.sector,
        prospect.source,
        mx_note,
        cv_filename,
        source_url_line,
        context_line,
        careers_line,
        prospect.subject,
        body_with_sig,
        now_hms()
    );
    let markup = json!({
        "inline_keyboard": [
            [
                { "text": "✅ Approuver & Mettre en file", "callback_data": format!("prospect:approve:{}", prospect.id) }
            ],
            [
                { "text": format!("🌐 Changer -> {}", alt_lang), "callback_data": format!("prospect:toggle_lang:{}", prospect.id) },
                { "text": "🔄 Régénérer", "callback_data": format!("prospect:regen:{}", prospect.id) }
            ],
            [
                { "text": "❌ Ignorer", "callback_data": format!("prospect:ignore:{}", prospect.id) },
                { "text": "📬 File d'attente", "callback_data": "menu:queue" }
            ],
            [
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]
        ]
    });
    (text, markup)
}

/// Formate le résumé clair d'une fournée `/hunt`, `/hunt_posts` ou `/discover` avec
/// télémétrie transparente du moteur de recherche (`SearXNG` / `Brave` / `DDG+Bing`),
/// résultats bruts, raisons exactes d'écartement, cibles prêtes et `portal_only`.
fn format_hunt_batch_summary(
    title: &str,
    report: &HuntReport,
    inserted_ready_ids: &[(i64, &discovery::DiscoveredProspect)],
    auto_send_enabled: bool,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("🎯 {} — {}", title, report.sector));
    if !report.search_backend.trim().is_empty() {
        lines.push(format!(
            "🔎 Recherche : {} | {} résultat(s) brut(s)",
            report.search_backend, report.raw_search_hits
        ));
    }
    if !report.search_status_notes.is_empty() {
        let notes: Vec<&str> = report
            .search_status_notes
            .iter()
            .take(6)
            .map(String::as_str)
            .collect();
        lines.push(format!("📡 Statuts HTTP : {}", notes.join(" | ")));
    }
    lines.push(format!(
        "📊 Télémétrie : {} analysé(s) | ✅ {} courriel(s) valide(s) | 🌐 {} portail(s) ATS | ⏭️ {} écarté(s)",
        report.analyzed,
        inserted_ready_ids.len(),
        report.portal_only.len(),
        report.skipped.len()
    ));

    let fs = &report.filter_stats;
    let mut reasons = Vec::new();
    if fs.no_email_in_snippet > 0 {
        reasons.push(format!("sans courriel: {}", fs.no_email_in_snippet));
    }
    if fs.no_hiring_intent > 0 {
        reasons.push(format!(
            "sans intention d'embauche: {}",
            fs.no_hiring_intent
        ));
    }
    if fs.blocked_email > 0 {
        reasons.push(format!("courriels bloqués: {}", fs.blocked_email));
    }
    if fs.duplicate > 0 {
        reasons.push(format!("doublons: {}", fs.duplicate));
    }
    if fs.invalid_mx > 0 {
        reasons.push(format!("MX invalide: {}", fs.invalid_mx));
    }
    if fs.off_topic_or_geo > 0 {
        reasons.push(format!("hors-sujet/hors-QC: {}", fs.off_topic_or_geo));
    }
    if !reasons.is_empty() {
        lines.push(format!("🧪 Filtres : {}", reasons.join(" · ")));
    }

    if !inserted_ready_ids.is_empty() {
        lines.push("\n✅ Cibles prêtes avec courriel public (MX OK) :".to_string());
        for (pid, p) in inserted_ready_ids {
            let generic_tag = if p.email_is_generic_fallback {
                " [repli PME]"
            } else {
                ""
            };
            let source_tag = if p.source == "linkedin_post" {
                " [LinkedIn]"
            } else if p.source == "direct_dork" {
                " [Dork]"
            } else {
                ""
            };
            let rec_tag = if !p.recruiter_name.trim().is_empty() {
                format!(" ({})", p.recruiter_name.trim())
            } else {
                String::new()
            };
            lines.push(format!(
                "• #{} {}{} — {} ({}, MX OK{}{})",
                pid,
                p.company,
                rec_tag,
                p.email,
                p.language.to_uppercase(),
                source_tag,
                generic_tag
            ));
        }
        if auto_send_enabled {
            lines.push(
                "\n🚀 Auto-Envoi ON : les brouillons validés sont placés en file progressive (`approved`, délai 8–20 min)."
                    .to_string(),
            );
        } else {
            lines.push(
                "\n📝 Les aperçus complets suivent ci-dessous pour approbation manuelle."
                    .to_string(),
            );
        }
    } else {
        lines.push(
            "\nℹ️ 0 cible retenue sur cette fournée (voir statuts HTTP et filtres ci-dessus ; configure SEARXNG_URL ou BRAVE_SEARCH_API_KEY dans .env si DDG/Bing limite le trafic)."
                .to_string(),
        );
    }

    if !report.portal_only.is_empty() {
        lines.push(
            "\n🌐 Portails carrières uniquement (`portal_only`, zéro courriel inventé) :"
                .to_string(),
        );
        for p in &report.portal_only {
            lines.push(format!(
                "• {} ({}) — {}",
                p.company,
                p.language.to_uppercase(),
                p.careers_url
            ));
        }
    }

    lines.push(format!("\n🕒 {}", now_hms()));
    lines.join("\n")
}

/// Décide si la tâche de fond peut expédier maintenant le prochain prospect `approved`.
fn should_dispatch_approved_now(
    next_allowed_at: Option<Instant>,
    now: Instant,
    used_today: i32,
    daily_limit: i32,
) -> bool {
    if used_today >= daily_limit {
        return false;
    }
    match next_allowed_at {
        Some(target) => now >= target,
        None => true,
    }
}

/// Persiste les résultats d'un `HuntReport` (prêts + `portal_only`), génère les brouillons LLM
/// vérifiés, poste le résumé de la fournée puis envoie les aperçus interactifs sur Telegram.
async fn process_and_notify_hunt_report(
    title: &str,
    report: HuntReport,
    db: &Arc<Mutex<SpontaneousDb>>,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
    workspace_dir: &Path,
) {
    let auto_send_enabled = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get_settings()
            .map(|s| s.auto_send_enabled)
            .unwrap_or(false)
    };

    // 1. Insère les `portal_only` en SQLite (déduplication par domaine)
    for po in &report.portal_only {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.insert_portal_only_prospect(
            &po.company,
            &po.domain,
            &po.sector,
            &po.language,
            &po.source,
            &po.careers_url,
            &po.company_context,
        );
    }

    // 2. Insère les prospects prêts avec courriel valide (`recruiter_name` & `source_url` inclus)
    let mut inserted_ready: Vec<(i64, usize)> = Vec::new();
    for (idx, p) in report.ready.iter().enumerate() {
        let context_to_save = if !p.post_excerpt.trim().is_empty() {
            p.post_excerpt.as_str()
        } else {
            p.company_context.as_str()
        };
        let inserted_id = {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .insert_prospect_detailed(&NewProspect {
                    company: &p.company,
                    domain: &p.domain,
                    email: &p.email,
                    sector: &p.sector,
                    language: &p.language,
                    source: &p.source,
                    status: STATUS_DISCOVERED,
                    careers_url: &p.careers_url,
                    company_context: context_to_save,
                    recruiter_name: &p.recruiter_name,
                    source_url: &p.source_url,
                })
                .ok()
                .flatten()
        };
        if let Some(pid) = inserted_id {
            inserted_ready.push((pid, idx));
        }
    }

    // 3. Envoie immédiatement le résumé clair de la fournée sur Telegram
    let summary_pairs: Vec<(i64, &discovery::DiscoveredProspect)> = inserted_ready
        .iter()
        .map(|(pid, idx)| (*pid, &report.ready[*idx]))
        .collect();
    let summary_text = format_hunt_batch_summary(title, &report, &summary_pairs, auto_send_enabled);
    send_tg_message(
        tg_client,
        tg_url,
        chat_id,
        &summary_text,
        Some(json!({
            "inline_keyboard": [[
                { "text": "📬 File d'attente", "callback_data": "menu:queue" },
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]]
        })),
    )
    .await;

    // 4. Pour chaque prospect prêt : rédige le brouillon et envoie l'aperçu (ou met en file auto)
    for (pid, idx) in inserted_ready {
        let discovered = &report.ready[idx];
        let prospect_opt = {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            guard.get_prospect(pid).ok().flatten()
        };
        let Some(mut prospect) = prospect_opt else {
            continue;
        };

        match drafting::draft_outreach_email(workspace_dir, &prospect).await {
            Ok(draft) => {
                println!(
                    "[drafting] Brouillon #{} généré par {} (repli={}).",
                    prospect.id, draft.model_used, draft.used_fallback
                );
                prospect.subject = draft.subject.clone();
                prospect.body = draft.body.clone();
                prospect.status = STATUS_DRAFTED.to_string();
                {
                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = guard.save_draft(prospect.id, &draft.subject, &draft.body);
                    if auto_send_enabled {
                        let _ = guard.approve_prospect(prospect.id);
                        prospect.status = db::STATUS_APPROVED.to_string();
                    }
                }

                let mx_note = format!(
                    "OK ({})",
                    discovered
                        .mx_hosts
                        .first()
                        .map(String::as_str)
                        .unwrap_or("valide")
                );
                if auto_send_enabled {
                    send_tg_message(
                        tg_client,
                        tg_url,
                        chat_id,
                        &format!(
                            "⏳ #{} {} ({}) ajouté à la file d'envoi progressive (`approved`).\n• Destinataire : {}\n• Objet : {}\n🕒 {}",
                            prospect.id,
                            prospect.company,
                            prospect.language.to_uppercase(),
                            prospect.email,
                            prospect.subject,
                            now_hms()
                        ),
                        None,
                    )
                    .await;
                } else {
                    let cv_display = format_cv_resolution_display(
                        mail::resolve_cv_attachment_for_language(workspace_dir, &prospect.language),
                    );
                    let (preview, kb) =
                        build_draft_preview(workspace_dir, &prospect, &cv_display, &mx_note);
                    send_tg_message(tg_client, tg_url, chat_id, &preview, Some(kb)).await;
                }
            }
            Err(e) => {
                send_tg_message(
                    tg_client,
                    tg_url,
                    chat_id,
                    &format!(
                        "⚠️ Brouillon non validé pour #{} {} : {}\n(Tu peux réessayer depuis /queue.)",
                        prospect.id, prospect.company, e
                    ),
                    None,
                )
                .await;
            }
        }
    }
}

/// Lance une session `/hunt` autonome (protégée contre les exécutions concurrentes).
#[allow(clippy::too_many_arguments)]
async fn run_hunt_session(
    title: &str,
    target_count: usize,
    hunt_lock: &Arc<tokio::sync::Mutex<()>>,
    db: &Arc<Mutex<SpontaneousDb>>,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
    workspace_dir: &Path,
) {
    let Ok(_guard_lock) = hunt_lock.try_lock() else {
        send_tg_message(
            tg_client,
            tg_url,
            chat_id,
            "⏳ Une session de chasse est déjà en cours. Patiente jusqu'à sa fin.",
            None,
        )
        .await;
        return;
    };

    let (sector, existing_domains, existing_emails) = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let settings = guard.get_settings().unwrap_or_default();
        let sector = AUTOPILOT_SECTORS[settings.auto_hunt_sector_idx % AUTOPILOT_SECTORS.len()];
        let _ = guard.advance_hunt_sector(AUTOPILOT_SECTORS.len());
        let existing_dom = guard.list_existing_domains().unwrap_or_default();
        let existing_em = guard.list_existing_emails().unwrap_or_default();
        (sector, existing_dom, existing_em)
    };

    send_tg_message(
        tg_client,
        tg_url,
        chat_id,
        &format!(
            "🎯 {} lancée !\n• Secteur : {}\n• Objectif : {} nouvelle(s) cible(s) (posts LinkedIn + dorks + sites QC/MTL)\n• Déjà en base ignorés : {} domaine(s), {} courriel(s)\n⏳ Recherche multi-sources + SSRF-safe + MX + rédaction en cours...",
            title,
            sector,
            target_count,
            existing_domains.len(),
            existing_emails.len()
        ),
        None,
    )
    .await;

    match discovery::run_autonomous_hunt_batch(
        workspace_dir,
        sector,
        &existing_domains,
        &existing_emails,
        target_count,
    )
    .await
    {
        Ok(report) => {
            process_and_notify_hunt_report(
                title,
                report,
                db,
                tg_client,
                tg_url,
                chat_id,
                workspace_dir,
            )
            .await;
        }
        Err(e) => {
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!(
                    "❌ Erreur lors de la chasse autonome : {}\n🕒 {}",
                    e,
                    now_hms()
                ),
                None,
            )
            .await;
        }
    }
}

/// Lance une session dédiée `/hunt_posts [N]` (posts LinkedIn publics + dorks directs FR/EN).
#[allow(clippy::too_many_arguments)]
async fn run_posts_hunt_session(
    title: &str,
    target_count: usize,
    hunt_lock: &Arc<tokio::sync::Mutex<()>>,
    db: &Arc<Mutex<SpontaneousDb>>,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
    workspace_dir: &Path,
) {
    let Ok(_guard_lock) = hunt_lock.try_lock() else {
        send_tg_message(
            tg_client,
            tg_url,
            chat_id,
            "⏳ Une session de chasse est déjà en cours. Patiente jusqu'à sa fin.",
            None,
        )
        .await;
        return;
    };

    let (existing_domains, existing_emails) = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.list_existing_domains().unwrap_or_default(),
            guard.list_existing_emails().unwrap_or_default(),
        )
    };

    send_tg_message(
        tg_client,
        tg_url,
        chat_id,
        &format!(
            "🔍 {} lancée !\n• Cible : publications LinkedIn publiques & dorks directs (cybersécurité / SOC / IAM — Montréal / Québec / Canada)\n• Objectif : {} courriel(s) recruteur(s) validé(s) (MX OK)\n⏳ Recherche multi-sources (SearXNG / Brave / DDG+Bing) en cours...",
            title, target_count
        ),
        None,
    )
    .await;

    let report = discovery::run_posts_hunt_batch(
        workspace_dir,
        None,
        &existing_domains,
        &existing_emails,
        target_count,
    )
    .await;

    process_and_notify_hunt_report(title, report, db, tg_client, tg_url, chat_id, workspace_dir)
        .await;
}

async fn execute_imap_check(
    db: &Arc<Mutex<SpontaneousDb>>,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
) -> Result<String, String> {
    let cfg = MailConfig::from_env()?;
    let (sent_prospects, seen_uids) = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let prospects = guard.list_sent_domains().unwrap_or_default();
        let seen = guard.list_seen_imap_uids().unwrap_or_default();
        (prospects, seen)
    };

    let (events, newly_seen) = mail::poll_imap_inbox(&cfg, &sent_prospects, &seen_uids).await?;

    let mut fresh_alerts = 0usize;
    let mut fresh_bounces = 0usize;

    for ev in events {
        let already_seen = {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            guard.is_imap_uid_seen(ev.uid).unwrap_or(false)
        };
        if already_seen {
            continue;
        }

        if let Some(pid) = ev.matched_prospect_id {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            match ev.category {
                EmailCategory::Interview | EmailCategory::HumanReply => {
                    let _ = guard.update_status(pid, STATUS_REPLIED);
                }
                EmailCategory::Bounce => {
                    let _ = guard.update_status(pid, STATUS_BOUNCED);
                    fresh_bounces += 1;
                }
                _ => {}
            }
        }

        if matches!(
            ev.category,
            EmailCategory::Interview | EmailCategory::HumanReply
        ) {
            let badge = if ev.category == EmailCategory::Interview {
                "🎯 INVITATION D'ENTREVUE DÉTECTÉE"
            } else {
                "💬 RÉPONSE HUMAINE REÇUE"
            };
            let comp = ev.matched_company.as_deref().unwrap_or(&ev.from_domain);
            let alert_text = format!(
                "{}\n\n\
                 • Entreprise : {}\n\
                 • Expéditeur : {}\n\
                 • Objet : {}\n\
                 • Catégorie : {}\n\n\
                 Extrait sanitisé :\n{}\n\n\
                 🕒 {}",
                badge,
                comp,
                ev.from_addr,
                ev.subject,
                ev.category.as_label(),
                ev.sanitized_snippet,
                now_hms()
            );
            send_tg_message(tg_client, tg_url, chat_id, &alert_text, None).await;
            fresh_alerts += 1;
        }
    }

    {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        for uid in newly_seen {
            let _ = guard.mark_imap_uid_seen(uid, "INBOX");
        }
    }

    Ok(format!(
        "Veille IMAP terminée : {} alerte(s) réponse/entrevue, {} bounce(s).",
        fresh_alerts, fresh_bounces
    ))
}

/// Expédie un prospect via SMTP en vérifiant quota, syntaxe email, MX et conformité anti-AI slop.
async fn send_prospect_with_guards(
    db: &Arc<Mutex<SpontaneousDb>>,
    next_allowed_send_at: &Arc<Mutex<Option<Instant>>>,
    workspace_dir: &Path,
    prospect: &Prospect,
) -> Result<String, String> {
    let today = today_ymd();
    let (settings, used_before): (SpontaneousSettings, i32) = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let (allowed, used, limit) = guard
            .can_send_on_date(&today)
            .map_err(|e| format!("Erreur SQLite quota : {}", e))?;
        if !allowed {
            return Err(format!(
                "Plafond quotidien atteint ({}/{} aujourd'hui).",
                used, limit
            ));
        }
        (guard.get_settings().unwrap_or_default(), used)
    };

    // Re-vérifie la validité email + MX + brouillon avant tout envoi SMTP
    let _ = discovery::validate_email_address(&prospect.email)?;
    let _ = discovery::verify_domain_mx(&prospect.domain).await?;
    drafting::verify_outreach_draft(&prospect.subject, &prospect.body)
        .map_err(|v| format!("Brouillon rejeté avant envoi : {}", v.join(" ; ")))?;

    let mail_cfg = MailConfig::from_env()?;
    let cv = mail::send_prospect_email(&mail_cfg, workspace_dir, prospect).await?;

    {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.mark_sent(prospect, &today);
    }

    // Calcule le prochain créneau autorisé (warm-up aléatoire 8–20 min)
    let delay_secs =
        mail::compute_warmup_delay_secs(settings.min_delay_mins, settings.max_delay_mins);
    {
        let mut next = next_allowed_send_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *next = Some(Instant::now() + Duration::from_secs(delay_secs));
    }

    Ok(format!(
        "📤 Candidature envoyée !\n\n\
         • Entreprise : {} ({})\n\
         • Destinataire : {}\n\
         • Langue : {}\n\
         • Objet : {}\n\
         • Pièce jointe : {} [{}] ({} Ko)\n\
           Chemin : {}\n\
         • Quota du jour : {}/{}\n\
         • Prochain envoi possible dans ~{} min\n\
         🕒 {}",
        prospect.company,
        prospect.domain,
        prospect.email,
        prospect.language.to_uppercase(),
        prospect.subject,
        cv.attachment_filename,
        cv.source_label,
        cv.size_bytes / 1024,
        cv.path.display(),
        used_before + 1,
        settings.daily_limit,
        delay_secs / 60,
        now_hms()
    ))
}

/// Traite un cycle de la file d'envoi progressive (`status = 'approved'`).
async fn tick_approved_sender_queue(
    db: &Arc<Mutex<SpontaneousDb>>,
    next_allowed_send_at: &Arc<Mutex<Option<Instant>>>,
    workspace_dir: &Path,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
) {
    let today = today_ymd();
    let (used, limit, next_prospect) = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        let (_allowed, used, limit) = match guard.can_send_on_date(&today) {
            Ok(v) => v,
            Err(_) => return,
        };
        let next_p = guard.next_approved_prospect().ok().flatten();
        (used, limit, next_p)
    };

    let Some(mut prospect) = next_prospect else {
        return;
    };

    let allowed_at = {
        let guard = next_allowed_send_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard
    };
    if !should_dispatch_approved_now(allowed_at, Instant::now(), used, limit) {
        return;
    }

    load_env_files(workspace_dir);

    // Si le brouillon est vide, tente de le générer avant envoi
    if prospect.body.trim().is_empty() || prospect.subject.trim().is_empty() {
        match drafting::draft_outreach_email(workspace_dir, &prospect).await {
            Ok(draft) => {
                println!(
                    "[drafting] Brouillon #{} généré par {} (repli={}).",
                    prospect.id, draft.model_used, draft.used_fallback
                );
                prospect.subject = draft.subject.clone();
                prospect.body = draft.body.clone();
                let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.save_draft(prospect.id, &draft.subject, &draft.body);
                let _ = guard.approve_prospect(prospect.id);
            }
            Err(e) => {
                {
                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = guard.update_status(prospect.id, STATUS_DRAFTED);
                }
                send_tg_message(
                    tg_client,
                    tg_url,
                    chat_id,
                    &format!(
                        "⚠️ Envoi auto annulé pour #{} {} (rédaction impossible : {}). Remis en brouillon.",
                        prospect.id, prospect.company, e
                    ),
                    None,
                )
                .await;
                return;
            }
        }
    }

    match send_prospect_with_guards(db, next_allowed_send_at, workspace_dir, &prospect).await {
        Ok(confirmation) => {
            send_tg_message(tg_client, tg_url, chat_id, &confirmation, None).await;
        }
        Err(e) => {
            // Remet en `drafted` si le brouillon/MX/email est invalide pour éviter une boucle infinie
            if e.contains("Brouillon rejeté")
                || e.contains("MX")
                || e.contains("syntaxe")
                || e.contains("automatisée")
            {
                let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.update_status(prospect.id, STATUS_DRAFTED);
            }
            eprintln!(
                "[approved-sender] Envoi différé/bloqué pour #{} : {}",
                prospect.id, e
            );
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!(
                    "⚠️ File d'envoi progressive — #{} {} différé/bloqué : {}\n🕒 {}",
                    prospect.id,
                    prospect.company,
                    e,
                    now_hms()
                ),
                None,
            )
            .await;
        }
    }
}

/// Lance la soumission de jusqu'à `count` offres `portal_only` vers le worker navigateur isolé
/// `ats_worker` sur la tour RX (`RX_ATS_WORKER_URL/jobs/enqueue`). Si la file `portal_only` est
/// vide, exécute d'abord une recherche SearXNG ciblant Workday/Greenhouse/Lever/SmartRecruiters.
async fn run_apply_portals_session(
    count: usize,
    db: &Arc<Mutex<SpontaneousDb>>,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
    workspace_dir: &Path,
) {
    let target = count.clamp(1, 10);
    let worker_cfg = match AtsWorkerConfig::load_from_workspace(workspace_dir) {
        Ok(c) => c,
        Err(e) => {
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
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

    load_env_files(workspace_dir);
    let gmail_user = match MailConfig::from_env() {
        Ok(m) => m.gmail_user,
        Err(e) => {
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!(
                    "❌ Configuration `GMAIL_USER` requise pour les portails ATS : {}",
                    e
                ),
                None,
            )
            .await;
            return;
        }
    };

    let mut pending = {
        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
        guard.list_pending_portals(target).unwrap_or_default()
    };

    if pending.is_empty() {
        send_tg_message(
            tg_client,
            tg_url,
            chat_id,
            &format!(
                "🔎 File `portal_only` vide — recherche SearXNG d'offres ATS (Workday, Greenhouse, Lever, SmartRecruiters) au Québec/Canada (objectif : {})...",
                target
            ),
            None,
        )
        .await;

        let existing = {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            guard.list_existing_domains().unwrap_or_default()
        };
        let (discovered, backend, notes) =
            discovery::discover_ats_portals_via_searxng(workspace_dir, &existing, target).await;
        for po in &discovered {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.insert_portal_only_prospect(
                &po.company,
                &po.domain,
                &po.sector,
                &po.language,
                &po.source,
                &po.careers_url,
                &po.company_context,
            );
        }
        pending = {
            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
            guard.list_pending_portals(target).unwrap_or_default()
        };
        if pending.is_empty() {
            let notes_str = if notes.is_empty() {
                "aucune note".to_string()
            } else {
                notes.join(" | ")
            };
            send_tg_message(
                tg_client,
                tg_url,
                chat_id,
                &format!(
                    "ℹ️ Aucune nouvelle offre ATS trouvée.\n• Moteur : {}\n• Statuts : {}\n🕒 {}",
                    backend,
                    notes_str,
                    now_hms()
                ),
                None,
            )
            .await;
            return;
        }
    }

    let mut lines = vec![format!(
        "🌐 Envoi de {} offre(s) `portal_only` au worker ATS (RX) :",
        pending.len()
    )];
    let mut enqueued_ok = 0usize;

    for prospect in pending {
        let cv = match mail::resolve_cv_attachment_for_language(workspace_dir, &prospect.language) {
            Ok(c) => c,
            Err(e) => {
                lines.push(format!(
                    "• ⚠️ #{} {} ({}) — CV manquant : {}",
                    prospect.id,
                    prospect.company,
                    prospect.language.to_uppercase(),
                    e
                ));
                continue;
            }
        };

        let payload =
            match ats_worker::build_enqueue_payload(workspace_dir, &prospect, &gmail_user, &cv) {
                Ok(p) => p,
                Err(e) => {
                    lines.push(format!(
                        "• ⚠️ #{} {} — {}",
                        prospect.id, prospect.company, e
                    ));
                    continue;
                }
            };

        match ats_worker::enqueue_job(&worker_cfg, &payload).await {
            Ok(resp) => {
                {
                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = guard.mark_portal_enqueued(prospect.id);
                }
                enqueued_ok += 1;
                lines.push(format!(
                    "• ✅ #{} {} [{}] -> job `{}`\n   CV : {} ({})\n   Portail : {}",
                    prospect.id,
                    prospect.company,
                    prospect.language.to_uppercase(),
                    resp.job_id,
                    cv.attachment_filename,
                    cv.path.display(),
                    prospect.careers_url
                ));
            }
            Err(e) => {
                lines.push(format!(
                    "• ❌ #{} {} — échec enqueue : {}",
                    prospect.id, prospect.company, e
                ));
            }
        }
    }

    if enqueued_ok > 0 {
        lines.push(
            "\n📡 Surveillance temps réel active : je t'alerte immédiatement en cas de CAPTCHA (noVNC) ou dès qu'un formulaire est prêt pour ton approbation avant soumission."
                .to_string(),
        );
    }
    lines.push(format!("🕒 {}", now_hms()));

    send_tg_message(
        tg_client,
        tg_url,
        chat_id,
        &lines.join("\n"),
        Some(json!({
            "inline_keyboard": [[
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]]
        })),
    )
    .await;
}

/// Surveille `GET {RX_ATS_WORKER_URL}/jobs/status` et déclenche les alertes Telegram temps réel
/// (`needs_human_captcha`, `awaiting_submit_approval`, relais OTP IMAP 6 chiffres, `submitted`, `failed`).
async fn tick_ats_worker_monitor(
    db: &Arc<Mutex<SpontaneousDb>>,
    notified_states: &Arc<Mutex<HashSet<(String, String)>>>,
    workspace_dir: &Path,
    tg_client: &Client,
    tg_url: &str,
    chat_id: i64,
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
                            { "text": "⏭️ Ignorer cette offre", "callback_data": format!("ats:cancel:{}", job.job_id) }
                        ]
                    ]
                });
                send_tg_message(tg_client, tg_url, chat_id, &alert, Some(kb)).await;
            }
            "needs_email_otp" | "awaiting_otp" => {
                // Tente d'extraire automatiquement le code 6 chiffres reçu dans les 5 dernières min via IMAP (rustls)
                load_env_files(workspace_dir);
                if let Ok(mail_cfg) = MailConfig::from_env() {
                    let hint = job.otp_domain_hint.as_deref().or_else(|| {
                        if job.company.trim().is_empty() {
                            None
                        } else {
                            Some(job.company.as_str())
                        }
                    });
                    if let Ok(Some(otp)) = mail::fetch_recent_ats_otp_code(&mail_cfg, hint, 5).await
                        && ats_worker::send_otp_code(&cfg, &job.job_id, &otp.code)
                            .await
                            .is_ok()
                    {
                        {
                            let mut guard =
                                notified_states.lock().unwrap_or_else(|e| e.into_inner());
                            guard.insert(state_key);
                        }
                        send_tg_message(
                            tg_client,
                            tg_url,
                            chat_id,
                            &format!(
                                "🔑 Code de vérification ATS (6 chiffres) extrait via IMAP et transmis au worker pour {} (expéditeur : {}, objet : {}).\n🕒 {}",
                                job.company,
                                otp.from_addr,
                                otp.subject,
                                now_hms()
                            ),
                            None,
                        )
                        .await;
                    }
                }
            }
            "awaiting_submit_approval" => {
                {
                    let mut guard = notified_states.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(state_key);
                }
                let summary = ats_worker::format_submit_approval_summary(&job);
                let kb = json!({
                    "inline_keyboard": [
                        [
                            { "text": "✅ Approuver & Soumettre", "callback_data": format!("ats:submit:{}", job.job_id) },
                            { "text": "❌ Annuler", "callback_data": format!("ats:cancel:{}", job.job_id) }
                        ]
                    ]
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
                if let Some(pid) = job.resolved_prospect_id() {
                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = guard.mark_portal_submitted(pid);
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
                        "✅ Candidature portail ATS soumise avec succès !\n• Entreprise : {}\n• Poste : {}\n• Job ID : {}{}\n🕒 {}",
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
                let err_txt = job.error.as_deref().unwrap_or("erreur inconnue");
                send_tg_message(
                    tg_client,
                    tg_url,
                    chat_id,
                    &format!(
                        "⚠️ Échec worker ATS pour {} (job `{}`) : {}\n🕒 {}",
                        job.company,
                        job.job_id,
                        err_txt,
                        now_hms()
                    ),
                    None,
                )
                .await;
            }
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Installe explicitement le fournisseur CryptoProvider `aws-lc-rs` pour rustls 0.23
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let workspace_dir = resolve_workspace_dir();
    load_env_files(&workspace_dir);

    let agent_dir = workspace_dir.join("spontaneous_mail_agent");
    let opened_db = SpontaneousDb::open(&agent_dir)?;
    let db_path_display = opened_db.db_path.display().to_string();
    let db = Arc::new(Mutex::new(opened_db));
    let next_allowed_send_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let hunt_lock = Arc::new(tokio::sync::Mutex::new(()));
    let ats_notified_states: Arc<Mutex<HashSet<(String, String)>>> =
        Arc::new(Mutex::new(HashSet::new()));

    let token = env::var("SPONTANEOUS_BOT_TOKEN")
        .or_else(|_| env::var("TELEGRAM_SPONTANEOUS_TOKEN"))
        .expect("SPONTANEOUS_BOT_TOKEN manquant dans .env");
    let allowed_chat_id: i64 = env::var("TELEGRAM_CHAT_ID")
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

    let tg_client = Client::builder().timeout(Duration::from_secs(45)).build()?;
    let tg_url = format!("https://api.telegram.org/bot{}", token);

    println!(
        "spontaneous_mail_agent actif sur Telegram (SQLite : {}, filtre user_id : {}, IMAP : {}s, file approved : {}s, ATS worker : {}).",
        db_path_display,
        allowed_user_id.is_some(),
        IMAP_POLL_INTERVAL_SECS,
        APPROVED_QUEUE_POLL_SECS,
        if AtsWorkerConfig::is_configured(&workspace_dir) {
            "actif"
        } else {
            "non configuré"
        }
    );

    // 0. Tâche de fond : polling léger du worker ATS sur RX (CAPTCHA / OTP IMAP / approbation soumission)
    {
        let db_bg = Arc::clone(&db);
        let notified_bg = Arc::clone(&ats_notified_states);
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let ws_bg = workspace_dir.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(ATS_WORKER_POLL_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                tick_ats_worker_monitor(
                    &db_bg,
                    &notified_bg,
                    &ws_bg,
                    &client_bg,
                    &tg_url_bg,
                    allowed_chat_id,
                )
                .await;
            }
        });
    }

    // 1. Tâche de fond IMAP toutes les 5 minutes
    {
        let db_bg = Arc::clone(&db);
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let ws_bg = workspace_dir.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(IMAP_POLL_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                load_env_files(&ws_bg);
                if let Err(e) =
                    execute_imap_check(&db_bg, &client_bg, &tg_url_bg, allowed_chat_id).await
                {
                    eprintln!("[imap-bg] Veille IMAP en erreur ({}).", e);
                }
            }
        });
    }

    // 2. Tâche de fond : file d'envoi progressive (`approved`) avec warm-up 8–20 min + plafond quotidien
    {
        let db_bg = Arc::clone(&db);
        let next_send_bg = Arc::clone(&next_allowed_send_at);
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let ws_bg = workspace_dir.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(APPROVED_QUEUE_POLL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                tick_approved_sender_queue(
                    &db_bg,
                    &next_send_bg,
                    &ws_bg,
                    &client_bg,
                    &tg_url_bg,
                    allowed_chat_id,
                )
                .await;
            }
        });
    }

    // 3. Tâche de fond : veille autonome planifiée (1 chasse / jour à partir de 09h00 locale si activée)
    {
        let db_bg = Arc::clone(&db);
        let hunt_lock_bg = Arc::clone(&hunt_lock);
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let ws_bg = workspace_dir.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(AUTO_HUNT_CHECK_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                let today = today_ymd();
                let should_run = {
                    let guard = db_bg.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.get_settings() {
                        Ok(s) => {
                            s.auto_hunt_enabled
                                && Local::now().hour() >= 9
                                && s.auto_hunt_last_date != today
                        }
                        Err(_) => false,
                    }
                };
                if should_run {
                    {
                        let guard = db_bg.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = guard.set_auto_hunt_last_date(&today);
                    }
                    load_env_files(&ws_bg);
                    run_hunt_session(
                        "Veille autonome planifiée",
                        DEFAULT_HUNT_COUNT,
                        &hunt_lock_bg,
                        &db_bg,
                        &client_bg,
                        &tg_url_bg,
                        allowed_chat_id,
                        &ws_bg,
                    )
                    .await;
                }
            }
        });
    }

    let mut offset: i64 = 0;
    loop {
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

                // 1. Messages entrants
                if let Some(msg) = update.get("message") {
                    if !is_authorized_message(msg, allowed_chat_id, allowed_user_id) {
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

                    if text == "/start" || text == "/menu" || text == "/help" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_main_menu_view(&guard)
                        };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &body, Some(markup))
                            .await;
                        continue;
                    }

                    if text == "/options" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_options_view(&guard, &workspace_dir)
                        };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &body, Some(markup))
                            .await;
                        continue;
                    }

                    if text == "/stats" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_stats_view(&guard)
                        };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &body, Some(markup))
                            .await;
                        continue;
                    }

                    if text == "/queue" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_queue_view(&guard)
                        };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &body, Some(markup))
                            .await;
                        continue;
                    }

                    if text == "/apply_portals" || text.starts_with("/apply_portals ") {
                        let requested = text
                            .strip_prefix("/apply_portals")
                            .unwrap_or("")
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(DEFAULT_APPLY_PORTALS_COUNT)
                            .clamp(1, 10);
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            run_apply_portals_session(
                                requested,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if text == "/hunt_posts" || text.starts_with("/hunt_posts ") {
                        let requested = text
                            .strip_prefix("/hunt_posts")
                            .unwrap_or("")
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(DEFAULT_HUNT_COUNT)
                            .clamp(1, 12);
                        let hunt_lock_c = Arc::clone(&hunt_lock);
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            load_env_files(&ws_c);
                            run_posts_hunt_session(
                                "Chasse Posts LinkedIn (/hunt_posts)",
                                requested,
                                &hunt_lock_c,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if text == "/hunt" || text.starts_with("/hunt ") {
                        let requested = text
                            .strip_prefix("/hunt")
                            .unwrap_or("")
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(DEFAULT_HUNT_COUNT)
                            .clamp(1, 12);
                        let hunt_lock_c = Arc::clone(&hunt_lock);
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            load_env_files(&ws_c);
                            run_hunt_session(
                                "Chasse autonome (/hunt)",
                                requested,
                                &hunt_lock_c,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if text == "/check_mail" {
                        send_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            "📥 Vérification IMAP en cours...",
                            None,
                        )
                        .await;
                        let reply =
                            match execute_imap_check(&db, &tg_client, &tg_url, allowed_chat_id)
                                .await
                            {
                                Ok(msg) => format!("✅ {}\n🕒 {}", msg, now_hms()),
                                Err(e) => format!("❌ Erreur IMAP : {}\n🕒 {}", e, now_hms()),
                            };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &reply, None).await;
                        continue;
                    }

                    if text.starts_with("/test_mail") {
                        load_env_files(&workspace_dir);
                        let send_self = text.contains("self") || text.contains("--send");
                        send_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            "🧪 Test SMTP + IMAP Gmail (pure-Rust rustls) en cours...",
                            None,
                        )
                        .await;
                        let report = match MailConfig::from_env() {
                            Ok(cfg) => {
                                let smtp_res = mail::test_smtp_connection(&cfg, send_self).await;
                                let imap_res = mail::test_imap_connection(&cfg).await;
                                let cv_fr_res =
                                    mail::resolve_cv_attachment_for_language(&workspace_dir, "fr");
                                let cv_en_res =
                                    mail::resolve_cv_attachment_for_language(&workspace_dir, "en");
                                format!(
                                    "🧪 Résultat /test_mail\n\n\
                                     • SMTP : {}\n\
                                     • IMAP : {}\n\
                                     • CV PDF FR : {}\n\
                                     • CV PDF EN : {}\n\
                                     🕒 {}",
                                    match smtp_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    match imap_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    format_cv_resolution_display(cv_fr_res),
                                    format_cv_resolution_display(cv_en_res),
                                    now_hms()
                                )
                            }
                            Err(e) => format!("❌ Configuration .env incomplète : {}", e),
                        };
                        send_tg_message(&tg_client, &tg_url, allowed_chat_id, &report, None).await;
                        continue;
                    }

                    if let Some(rest) = text.strip_prefix("/add") {
                        let tokens: Vec<&str> = rest.split_whitespace().collect();
                        if tokens.is_empty() {
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                allowed_chat_id,
                                "Usage : /add <domaine_ou_email> [secteur] [fr|en]\nExemple : /add entreprise.ca MSSP",
                                None,
                            )
                            .await;
                            continue;
                        }
                        let target = tokens[0];
                        let (sector_opt, lang_opt) = if tokens.len() >= 3 {
                            let last = *tokens.last().unwrap_or(&"fr");
                            if last.eq_ignore_ascii_case("fr") || last.eq_ignore_ascii_case("en") {
                                let sec = tokens[1..tokens.len() - 1].join(" ");
                                (Some(sec), Some(last))
                            } else {
                                (Some(tokens[1..].join(" ")), None)
                            }
                        } else if tokens.len() == 2 {
                            let second = tokens[1];
                            if second.eq_ignore_ascii_case("fr")
                                || second.eq_ignore_ascii_case("en")
                            {
                                (None, Some(second))
                            } else {
                                (Some(second.to_string()), None)
                            }
                        } else {
                            (None, None)
                        };

                        send_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            &format!(
                                "🔎 Inspection SSRF-safe + détection FR/EN + DNS MX pour `{}`...",
                                target
                            ),
                            None,
                        )
                        .await;

                        match discovery::resolve_manual_prospect(
                            target,
                            sector_opt.as_deref(),
                            lang_opt,
                        )
                        .await
                        {
                            Ok(DomainInspectionOutcome::ReadyEmail(found)) => {
                                let insert_res = {
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.insert_prospect_full(
                                        &found.company,
                                        &found.domain,
                                        &found.email,
                                        &found.sector,
                                        &found.language,
                                        &found.source,
                                        STATUS_DISCOVERED,
                                        &found.careers_url,
                                        &found.company_context,
                                    )
                                };
                                match insert_res {
                                    Ok(Some(pid)) => {
                                        let prospect = {
                                            let guard =
                                                db.lock().unwrap_or_else(|e| e.into_inner());
                                            guard.get_prospect(pid).ok().flatten()
                                        };
                                        if let Some(mut p) = prospect {
                                            send_tg_message(
                                                &tg_client,
                                                &tg_url,
                                                allowed_chat_id,
                                                &format!(
                                                    "✅ Prospect #{} validé ({}, MX OK : {}) — rédaction via Ollama...",
                                                    p.id,
                                                    p.language.to_uppercase(),
                                                    found.mx_hosts.first().map(String::as_str).unwrap_or("OK")
                                                ),
                                                None,
                                            )
                                            .await;

                                            match drafting::draft_outreach_email(&workspace_dir, &p)
                                                .await
                                            {
                                                Ok(draft) => {
                                                    p.subject = draft.subject.clone();
                                                    p.body = draft.body.clone();
                                                    p.status = STATUS_DRAFTED.to_string();
                                                    let auto_on = {
                                                        let guard = db
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner());
                                                        let _ = guard.save_draft(
                                                            p.id,
                                                            &draft.subject,
                                                            &draft.body,
                                                        );
                                                        let on = guard
                                                            .get_settings()
                                                            .map(|s| s.auto_send_enabled)
                                                            .unwrap_or(false);
                                                        if on {
                                                            let _ = guard.approve_prospect(p.id);
                                                        }
                                                        on
                                                    };

                                                    if auto_on {
                                                        send_tg_message(
                                                            &tg_client,
                                                            &tg_url,
                                                            allowed_chat_id,
                                                            &format!(
                                                                "⏳ Auto-Envoi ON : #{} {} ajouté à la file progressive (`approved`, warm-up 8–20 min).\n• Objet : {}\n🕒 {}",
                                                                p.id,
                                                                p.company,
                                                                p.subject,
                                                                now_hms()
                                                            ),
                                                            None,
                                                        )
                                                        .await;
                                                    } else {
                                                        let cv_display =
                                                            format_cv_resolution_display(
                                                                mail::resolve_cv_attachment_for_language(
                                                                    &workspace_dir,
                                                                    &p.language,
                                                                ),
                                                            );
                                                        let mx_note = format!(
                                                            "OK ({})",
                                                            found
                                                                .mx_hosts
                                                                .first()
                                                                .map(String::as_str)
                                                                .unwrap_or("valide")
                                                        );
                                                        let (preview, kb) = build_draft_preview(
                                                            &workspace_dir,
                                                            &p,
                                                            &cv_display,
                                                            &mx_note,
                                                        );
                                                        send_tg_message(
                                                            &tg_client,
                                                            &tg_url,
                                                            allowed_chat_id,
                                                            &preview,
                                                            Some(kb),
                                                        )
                                                        .await;
                                                    }
                                                }
                                                Err(e) => {
                                                    send_tg_message(
                                                        &tg_client,
                                                        &tg_url,
                                                        allowed_chat_id,
                                                        &format!("❌ Rédaction rejetée : {}", e),
                                                        None,
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                    }
                                    Ok(None) => {
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            allowed_chat_id,
                                            &format!(
                                                "ℹ️ Domaine `{}` déjà présent dans spontaneous.db (règle 1 envoi max par domaine).",
                                                found.domain
                                            ),
                                            None,
                                        )
                                        .await;
                                    }
                                    Err(e) => {
                                        send_tg_message(
                                            &tg_client,
                                            &tg_url,
                                            allowed_chat_id,
                                            &format!("❌ Erreur SQLite : {}", e),
                                            None,
                                        )
                                        .await;
                                    }
                                }
                            }
                            Ok(DomainInspectionOutcome::PortalOnly(po)) => {
                                {
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = guard.insert_portal_only_prospect(
                                        &po.company,
                                        &po.domain,
                                        &po.sector,
                                        &po.language,
                                        &po.source,
                                        &po.careers_url,
                                        &po.company_context,
                                    );
                                }
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &format!(
                                        "🌐 {} ({}) classée `portal_only` : aucun courriel public exposé (zéro adresse inventée).\n• Langue détectée : {}\n• Portail carrières : {}",
                                        po.company,
                                        po.domain,
                                        po.language.to_uppercase(),
                                        po.careers_url
                                    ),
                                    None,
                                )
                                .await;
                            }
                            Ok(DomainInspectionOutcome::Skipped { domain, reason }) => {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &format!("⚠️ Domaine `{}` écarté : {}", domain, reason),
                                    None,
                                )
                                .await;
                            }
                            Err(e) => {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &format!("❌ Validation refusée : {}", e),
                                    None,
                                )
                                .await;
                            }
                        }
                        continue;
                    }

                    if let Some(rest) = text.strip_prefix("/discover") {
                        let kws = rest.trim().to_string();
                        if kws.is_empty() {
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                allowed_chat_id,
                                "Usage : /discover <mots_cles> (ex. /discover MSSP cybersecurite Montreal)",
                                None,
                            )
                            .await;
                            continue;
                        }
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            send_tg_message(
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &format!(
                                    "🔎 Prospection assistée en cours pour `{}` (SSRF-safe + redirections + FR/EN + MX)...",
                                    kws
                                ),
                                None,
                            )
                            .await;
                            let (existing_domains, existing_emails) = {
                                let guard = db_c.lock().unwrap_or_else(|e| e.into_inner());
                                (
                                    guard.list_existing_domains().unwrap_or_default(),
                                    guard.list_existing_emails().unwrap_or_default(),
                                )
                            };
                            match discovery::discover_prospects(
                                &ws_c,
                                &kws,
                                &existing_domains,
                                &existing_emails,
                                5,
                            )
                            .await
                            {
                                Ok(report) => {
                                    process_and_notify_hunt_report(
                                        "Prospection (/discover)",
                                        report,
                                        &db_c,
                                        &client_c,
                                        &tg_url_c,
                                        allowed_chat_id,
                                        &ws_c,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    send_tg_message(
                                        &client_c,
                                        &tg_url_c,
                                        allowed_chat_id,
                                        &format!("❌ Erreur prospection : {}", e),
                                        None,
                                    )
                                    .await;
                                }
                            }
                        });
                        continue;
                    }
                }

                // 2. Callbacks inline
                if let Some(cb) = update.get("callback_query") {
                    if !is_authorized_callback(cb, allowed_chat_id, allowed_user_id) {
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

                    let _ = tg_client
                        .post(format!("{}/answerCallbackQuery", tg_url))
                        .json(&json!({ "callback_query_id": cb_id }))
                        .send()
                        .await;

                    if data == "menu:main" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_main_menu_view(&guard)
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:apply_portals" {
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            run_apply_portals_session(
                                DEFAULT_APPLY_PORTALS_COUNT,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if let Some(rest) = data.strip_prefix("ats:") {
                        let mut parts = rest.splitn(2, ':');
                        let action = parts.next().unwrap_or("");
                        let job_id = parts.next().unwrap_or("").trim();
                        if !job_id.is_empty() {
                            let reply = match AtsWorkerConfig::load_from_workspace(&workspace_dir) {
                                Ok(cfg) => match action {
                                    "resume" => match ats_worker::resume_job(&cfg, job_id).await {
                                        Ok(_) => format!(
                                            "▶️ Reprise demandée sur le worker ATS pour le job `{}` (CAPTCHA résolu).\n🕒 {}",
                                            job_id,
                                            now_hms()
                                        ),
                                        Err(e) => format!(
                                            "❌ Impossible de reprendre `{}` : {}\n🕒 {}",
                                            job_id,
                                            e,
                                            now_hms()
                                        ),
                                    },
                                    "submit" => match ats_worker::submit_job(&cfg, job_id).await {
                                        Ok(_) => format!(
                                            "🚀 Soumission finale approuvée et envoyée au worker ATS pour le job `{}` !\n🕒 {}",
                                            job_id,
                                            now_hms()
                                        ),
                                        Err(e) => format!(
                                            "❌ Impossible de soumettre `{}` : {}\n🕒 {}",
                                            job_id,
                                            e,
                                            now_hms()
                                        ),
                                    },
                                    "cancel" => match ats_worker::cancel_job(&cfg, job_id).await {
                                        Ok(_) => format!(
                                            "⏭️ Offre ATS `{}` annulée/ignorée sur le worker.\n🕒 {}",
                                            job_id,
                                            now_hms()
                                        ),
                                        Err(e) => format!(
                                            "❌ Impossible d'annuler `{}` : {}\n🕒 {}",
                                            job_id,
                                            e,
                                            now_hms()
                                        ),
                                    },
                                    _ => format!("Action ATS inconnue : {}", action),
                                },
                                Err(e) => format!("❌ Worker ATS non configuré : {}", e),
                            };
                            send_tg_message(
                                &tg_client,
                                &tg_url,
                                allowed_chat_id,
                                &reply,
                                Some(json!({
                                    "inline_keyboard": [[
                                        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                    ]]
                                })),
                            )
                            .await;
                        }
                        continue;
                    }

                    if data == "menu:hunt_posts" {
                        let hunt_lock_c = Arc::clone(&hunt_lock);
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            load_env_files(&ws_c);
                            run_posts_hunt_session(
                                "Chasse Posts LinkedIn (/hunt_posts)",
                                DEFAULT_HUNT_COUNT,
                                &hunt_lock_c,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if data == "menu:hunt" {
                        let hunt_lock_c = Arc::clone(&hunt_lock);
                        let db_c = Arc::clone(&db);
                        let client_c = tg_client.clone();
                        let tg_url_c = tg_url.clone();
                        let ws_c = workspace_dir.clone();
                        tokio::spawn(async move {
                            load_env_files(&ws_c);
                            run_hunt_session(
                                "Chasse autonome (/hunt)",
                                DEFAULT_HUNT_COUNT,
                                &hunt_lock_c,
                                &db_c,
                                &client_c,
                                &tg_url_c,
                                allowed_chat_id,
                                &ws_c,
                            )
                            .await;
                        });
                        continue;
                    }

                    if data == "menu:stats" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_stats_view(&guard)
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:queue" {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            build_queue_view(&guard)
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:options" || data.starts_with("opt:") {
                        let (body, markup) = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            match data {
                                "opt:toggle_auto" => {
                                    let cur = guard.get_settings().unwrap_or_default();
                                    let _ = guard.set_auto_send_enabled(!cur.auto_send_enabled);
                                }
                                "opt:toggle_hunt" => {
                                    let cur = guard.get_settings().unwrap_or_default();
                                    let _ = guard.set_auto_hunt_enabled(!cur.auto_hunt_enabled);
                                }
                                "opt:limit:-1" => {
                                    let _ = guard.adjust_daily_limit(-1);
                                }
                                "opt:limit:+1" => {
                                    let _ = guard.adjust_daily_limit(1);
                                }
                                _ => {}
                            }
                            build_options_view(&guard, &workspace_dir)
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &body,
                            Some(markup),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:check_mail" {
                        let reply =
                            match execute_imap_check(&db, &tg_client, &tg_url, allowed_chat_id)
                                .await
                            {
                                Ok(m) => format!("📥 {}\n\n🕒 {}", m, now_hms()),
                                Err(e) => format!("❌ Erreur IMAP : {}\n\n🕒 {}", e, now_hms()),
                            };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &reply,
                            Some(json!({
                                "inline_keyboard": [[
                                    { "text": "🔄 Actualiser", "callback_data": "menu:check_mail" },
                                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                ]]
                            })),
                        )
                        .await;
                        continue;
                    }

                    if data == "menu:test_mail" {
                        load_env_files(&workspace_dir);
                        let reply = match MailConfig::from_env() {
                            Ok(cfg) => {
                                let smtp_res = mail::test_smtp_connection(&cfg, false).await;
                                let imap_res = mail::test_imap_connection(&cfg).await;
                                format!(
                                    "🧪 Diagnostic SMTP/IMAP (rustls)\n\n• SMTP : {}\n• IMAP : {}\n\n🕒 {}",
                                    match smtp_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    match imap_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    now_hms()
                                )
                            }
                            Err(e) => format!("❌ .env incomplet : {}\n\n🕒 {}", e, now_hms()),
                        };
                        edit_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            message_id,
                            &reply,
                            Some(json!({
                                "inline_keyboard": [[
                                    { "text": "🔄 Retester", "callback_data": "menu:test_mail" },
                                    { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                ]]
                            })),
                        )
                        .await;
                        continue;
                    }

                    if let Some(rest) = data.strip_prefix("prospect:") {
                        let mut parts = rest.split(':');
                        let action = parts.next().unwrap_or("");
                        let pid = parts.next().and_then(|s| s.parse::<i64>().ok());

                        let Some(id_num) = pid else {
                            continue;
                        };
                        let prospect_opt = {
                            let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            guard.get_prospect(id_num).ok().flatten()
                        };
                        let Some(mut prospect) = prospect_opt else {
                            edit_tg_message(
                                &tg_client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &format!("Prospect #{} introuvable.\n\n🕒 {}", id_num, now_hms()),
                                Some(json!({
                                    "inline_keyboard": [[
                                        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                    ]]
                                })),
                            )
                            .await;
                            continue;
                        };

                        match action {
                            "open" | "regen" | "toggle_lang" => {
                                if action == "toggle_lang" {
                                    let new_lang = if prospect.language.eq_ignore_ascii_case("en") {
                                        "fr"
                                    } else {
                                        "en"
                                    };
                                    prospect.language = new_lang.to_string();
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = guard.update_language(prospect.id, new_lang);
                                }

                                if action == "regen"
                                    || action == "toggle_lang"
                                    || prospect.body.trim().is_empty()
                                {
                                    edit_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        allowed_chat_id,
                                        message_id,
                                        &format!(
                                            "⏳ Rédaction « Zéro AI Slop » ({}) en cours pour {} ({})...\n🕒 {}",
                                            prospect.language.to_uppercase(),
                                            prospect.company,
                                            prospect.domain,
                                            now_hms()
                                        ),
                                        None,
                                    )
                                    .await;

                                    match drafting::draft_outreach_email(&workspace_dir, &prospect)
                                        .await
                                    {
                                        Ok(draft) => {
                                            prospect.subject = draft.subject.clone();
                                            prospect.body = draft.body.clone();
                                            prospect.status = STATUS_DRAFTED.to_string();
                                            let guard =
                                                db.lock().unwrap_or_else(|e| e.into_inner());
                                            let _ = guard.save_draft(
                                                prospect.id,
                                                &draft.subject,
                                                &draft.body,
                                            );
                                        }
                                        Err(e) => {
                                            edit_tg_message(
                                                &tg_client,
                                                &tg_url,
                                                allowed_chat_id,
                                                message_id,
                                                &format!(
                                                    "❌ Échec rédaction pour {} : {}\n\n🕒 {}",
                                                    prospect.company,
                                                    e,
                                                    now_hms()
                                                ),
                                                Some(json!({
                                                    "inline_keyboard": [[
                                                        { "text": "🔄 Réessayer", "callback_data": format!("prospect:regen:{}", prospect.id) },
                                                        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                                    ]]
                                                })),
                                            )
                                            .await;
                                            continue;
                                        }
                                    }
                                }

                                let cv_display = format_cv_resolution_display(
                                    mail::resolve_cv_attachment_for_language(
                                        &workspace_dir,
                                        &prospect.language,
                                    ),
                                );
                                let mx_note =
                                    match discovery::verify_domain_mx(&prospect.domain).await {
                                        Ok(hosts) => format!(
                                            "OK ({})",
                                            hosts.first().map(String::as_str).unwrap_or("valide")
                                        ),
                                        Err(e) => format!("⚠️ {}", e),
                                    };
                                let (preview, kb) = build_draft_preview(
                                    &workspace_dir,
                                    &prospect,
                                    &cv_display,
                                    &mx_note,
                                );
                                edit_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    message_id,
                                    &preview,
                                    Some(kb),
                                )
                                .await;
                            }
                            "approve" => {
                                let (approved_ok, used, limit, min_d, max_d) = {
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    let ok = guard.approve_prospect(prospect.id).unwrap_or(false);
                                    let s = guard.get_settings().unwrap_or_default();
                                    let used = guard.count_sent_on_date(&today_ymd()).unwrap_or(0);
                                    (ok, used, s.daily_limit, s.min_delay_mins, s.max_delay_mins)
                                };
                                let reply = if approved_ok {
                                    format!(
                                        "✅ Prospect #{} ({}) approuvé et placé en file d'envoi progressive !\n\n\
                                         • Destinataire : {}\n\
                                         • Langue : {}\n\
                                         • Quota du jour : {}/{}\n\
                                         • Délai warm-up entre envois : {}–{} min\n\
                                         Une confirmation Telegram sera envoyée dès l'expédition réelle.\n\n\
                                         🕒 {}",
                                        prospect.id,
                                        prospect.company,
                                        prospect.email,
                                        prospect.language.to_uppercase(),
                                        used,
                                        limit,
                                        min_d,
                                        max_d,
                                        now_hms()
                                    )
                                } else {
                                    format!(
                                        "⚠️ Impossible d'approuver #{} ({}) : statut actuel `{}` ou adresse manquante.\n🕒 {}",
                                        prospect.id,
                                        prospect.company,
                                        prospect.status,
                                        now_hms()
                                    )
                                };
                                edit_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    message_id,
                                    &reply,
                                    Some(json!({
                                        "inline_keyboard": [[
                                            { "text": "📬 File d'attente", "callback_data": "menu:queue" },
                                            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                        ]]
                                    })),
                                )
                                .await;
                            }
                            "send" => {
                                edit_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    message_id,
                                    &format!(
                                        "📤 Envoi SMTP en cours vers {} ({})...\n🕒 {}",
                                        prospect.email,
                                        prospect.company,
                                        now_hms()
                                    ),
                                    None,
                                )
                                .await;

                                let res = send_prospect_with_guards(
                                    &db,
                                    &next_allowed_send_at,
                                    &workspace_dir,
                                    &prospect,
                                )
                                .await;
                                let body = match res {
                                    Ok(ok) => ok,
                                    Err(e) => {
                                        format!("❌ Envoi refusé/échoué : {}\n🕒 {}", e, now_hms())
                                    }
                                };
                                edit_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    message_id,
                                    &body,
                                    Some(json!({
                                        "inline_keyboard": [[
                                            { "text": "📬 File d'attente", "callback_data": "menu:queue" },
                                            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                        ]]
                                    })),
                                )
                                .await;
                            }
                            "ignore" => {
                                {
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = guard.update_status(prospect.id, STATUS_IGNORED);
                                }
                                edit_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    message_id,
                                    &format!(
                                        "🗑️ Prospect #{} ({}) marqué comme ignoré.\n\n🕒 {}",
                                        prospect.id,
                                        prospect.company,
                                        now_hms()
                                    ),
                                    Some(json!({
                                        "inline_keyboard": [[
                                            { "text": "📬 File d'attente", "callback_data": "menu:queue" },
                                            { "text": "🏠 Menu principal", "callback_data": "menu:main" }
                                        ]]
                                    })),
                                )
                                .await;
                            }
                            _ => {}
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
    fn telegram_auth_requires_exact_i64_chat_and_optional_user() {
        let msg = json!({
            "chat": { "id": 12345_i64 },
            "from": { "id": 67890_i64 }
        });
        assert!(is_authorized_message(&msg, 12345, None));
        assert!(is_authorized_message(&msg, 12345, Some(67890)));
        assert!(!is_authorized_message(&msg, 12345, Some(99999)));
        assert!(!is_authorized_message(&msg, 11111, Some(67890)));

        let cb = json!({
            "id": "cb1",
            "from": { "id": 67890_i64 },
            "message": { "message_id": 5_i64, "chat": { "id": 12345_i64 } }
        });
        assert!(is_authorized_callback(&cb, 12345, Some(67890)));
        assert!(!is_authorized_callback(&cb, 12345, Some(11111)));
    }

    #[test]
    fn approved_queue_dispatch_guard_respects_daily_limit_and_warmup() {
        let now = Instant::now();
        // Quota atteint -> bloqué
        assert!(!should_dispatch_approved_now(None, now, 5, 5));
        // Quota libre et aucun délai en cours -> autorisé
        assert!(should_dispatch_approved_now(None, now, 2, 5));
        // Warm-up encore dans le futur -> bloqué
        assert!(!should_dispatch_approved_now(
            Some(now + Duration::from_secs(600)),
            now,
            2,
            5
        ));
        // Warm-up écoulé -> autorisé
        assert!(should_dispatch_approved_now(Some(now), now, 2, 5));
    }

    #[test]
    fn hunt_batch_summary_lists_ready_and_portal_only_with_telemetry() {
        let ready = discovery::DiscoveredProspect {
            company: "NordSecure".to_string(),
            domain: "nordsecure.ca".to_string(),
            email: "marc.tremblay@nordsecure.ca".to_string(),
            email_is_generic_fallback: false,
            sector: "MSSP".to_string(),
            language: "fr".to_string(),
            source: "linkedin_post".to_string(),
            mx_hosts: vec!["mail.nordsecure.ca".to_string()],
            careers_url: String::new(),
            company_context: "Poste SOC junior Montréal".to_string(),
            recruiter_name: "Marc Tremblay".to_string(),
            source_url: "https://www.linkedin.com/posts/marc-tremblay_soc-activity-1".to_string(),
            post_excerpt: "Poste SOC junior Montréal".to_string(),
        };
        let portal = discovery::PortalOnlyProspect {
            company: "MegaAir".to_string(),
            domain: "megaair.example".to_string(),
            sector: "Aviation".to_string(),
            language: "en".to_string(),
            source: "hunt".to_string(),
            careers_url: "https://megaair.myworkdayjobs.com/careers".to_string(),
            company_context: "Aviation".to_string(),
        };
        let report = HuntReport {
            sector: "MSSP & Cybersécurité".to_string(),
            analyzed: 4,
            ready: vec![ready.clone()],
            portal_only: vec![portal],
            skipped: vec![("bad.example".to_string(), "aucun MX".to_string())],
            search_backend: "Brave".to_string(),
            raw_search_hits: 14,
            search_status_notes: vec!["Brave HTTP 200 (14 résultat(s))".to_string()],
            filter_stats: discovery::HuntFilterStats {
                no_email_in_snippet: 2,
                duplicate: 1,
                ..Default::default()
            },
        };
        let summary = format_hunt_batch_summary("Chasse autonome", &report, &[(7, &ready)], false);
        assert!(summary.contains("Brave"));
        assert!(summary.contains("14 résultat(s) brut(s)"));
        assert!(summary.contains("4 analysé(s)"));
        assert!(summary.contains("NordSecure (Marc Tremblay)"));
        assert!(summary.contains("marc.tremblay@nordsecure.ca"));
        assert!(summary.contains("[LinkedIn]"));
        assert!(summary.contains("MegaAir"));
        assert!(summary.contains("https://megaair.myworkdayjobs.com/careers"));
    }
}
