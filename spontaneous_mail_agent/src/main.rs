//! # spontaneous_mail_agent
//!
//! 4e agent 100 % Rust du workspace `C:\Agents` dédié aux candidatures spontanées par courriel
//! via Gmail SMTP/IMAP (`rustls` uniquement — zéro OpenSSL), rédaction « Zéro AI Slop » via
//! `ollama_client` (`qwen4-agent:stable` RX 7900 XT + repli local ROG), validation DNS MX réelle
//! (`hickory-resolver`), base SQLite dédiée (`spontaneous_mail_agent/data/spontaneous.db`) et
//! contrôle complet sur Telegram (clavier inline `editMessageText` + `answerCallbackQuery`,
//! sans jamais supprimer l'historique).
//!
//! ## Variables `.env` requises
//! - `SPONTANEOUS_BOT_TOKEN` *(repli `TELEGRAM_SPONTANEOUS_TOKEN`)* : jeton du bot Telegram.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique (`i64`) du chat autorisé.
//! - `TELEGRAM_USER_ID` *(optionnel, recommandé)* : identifiant numérique (`i64`) de l'utilisateur (`from.id`).
//! - `GMAIL_USER` : adresse Gmail expéditrice.
//! - `GMAIL_APP_PASSWORD` : mot de passe d'application Gmail (les espaces éventuels sont retirés).
//! - `SMTP_HOST` *(défaut `smtp.gmail.com`)*, `SMTP_PORT` *(défaut `465`)*.
//! - `IMAP_HOST` *(défaut `imap.gmail.com`)*, `IMAP_PORT` *(défaut `993`)*.
//! - `SPONTANEOUS_DAILY_LIMIT` *(optionnel, défaut `5`)* et `SPONTANEOUS_CV_PATH` *(optionnel)*.
//! - `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_FALLBACK_URL`, `OLLAMA_FALLBACK_MODEL`, `OLLAMA_NUM_CTX`.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` et `from.id` (messages et `callback_query`).
//! - Interdiction stricte d'afficher ou logger les secrets `.env` (tokens, mots de passe, URLs Telegram).
//! - Garde-fou SSRF bloquant localhost, RFC1918 et métadonnées cloud lors de `/add` et `/discover`.
//! - Encapsulation `<untrusted_external_data>` de tout courriel entrant IMAP (zéro exécution d'action).

mod db;
mod discovery;
mod drafting;
mod mail;

use chrono::Local;
use db::{
    Prospect, STATUS_BOUNCED, STATUS_IGNORED, STATUS_REPLIED, SpontaneousDb, SpontaneousSettings,
};
use mail::{EmailCategory, MailConfig};
use reqwest::Client;
use serde_json::{Value, json};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const IMAP_POLL_INTERVAL_SECS: u64 = 300;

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

fn build_main_menu_view(db: &SpontaneousDb) -> (String, Value) {
    let stats = db.get_stats().unwrap_or_default();
    let settings = db.get_settings().unwrap_or_default();
    let sent_today = db.count_sent_on_date(&today_ymd()).unwrap_or(0);
    let auto_badge = if settings.auto_send_enabled {
        "🟢 ON"
    } else {
        "🔴 OFF (validation manuelle)"
    };

    let text = format!(
        "✉️ spontaneous_mail_agent — Menu principal\n\n\
         📊 Prospects SQLite : {} total | 📝 {} brouillon(s) | 📤 {} envoyé(s)\n\
         💬 Réponses : {} | ⚠️ Bounces : {} | 🗑️ Ignorés : {}\n\
         ⚙️ Auto-Envoi : {} | Quota du jour : {}/{}\n\n\
         Commandes : /start, /options, /add, /discover, /queue, /check_mail, /test_mail, /stats\n\
         🕒 Mis à jour : {}",
        stats.total,
        stats.drafted,
        stats.sent,
        stats.replied,
        stats.bounced,
        stats.ignored,
        auto_badge,
        sent_today,
        settings.daily_limit,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": "📬 File d'attente (/queue)", "callback_data": "menu:queue" },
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
    let cv_label = match mail::resolve_cv_attachment(workspace_dir) {
        Ok(cv) => format!("{} ({} Ko)", cv.attachment_filename, cv.size_bytes / 1024),
        Err(_) => "Aucun CV PDF détecté".to_string(),
    };

    let text = format!(
        "⚙️ spontaneous_mail_agent — Options (SQLite)\n\n\
         • Auto-Envoi : {}\n\
         • Plafond quotidien : {}/{} aujourd'hui\n\
         • Warm-Up délai : {}–{} min entre 2 envois\n\
         • Pièce jointe CV : {}\n\n\
         Mode OFF = aperçu complet + confirmation manuelle avant envoi.\n\
         Mode ON = envoi automatique dans la limite quotidienne + résumé Telegram.\n\n\
         🕒 Mis à jour : {}",
        auto_badge,
        sent_today,
        settings.daily_limit,
        settings.min_delay_mins,
        settings.max_delay_mins,
        cv_label,
        now_hms()
    );

    let markup = json!({
        "inline_keyboard": [
            [
                { "text": toggle_label, "callback_data": "opt:toggle_auto" }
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
         • Approuvés : {}\n\
         • Envoyés : {} (aujourd'hui : {}/{})\n\
         • Réponses reçues : {}\n\
         • Bounces : {}\n\
         • Ignorés : {}\n\n\
         🕒 Mis à jour : {}",
        s.total,
        s.discovered,
        s.drafted,
        s.approved,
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
    let items = db.list_queue(8).unwrap_or_default();
    if items.is_empty() {
        let text = format!(
            "📬 File d'attente vide.\n\nUtilise `/add <domaine_ou_email> [secteur] [fr|en]` ou `/discover <mots_cles>` pour ajouter des prospects.\n\n🕒 Mis à jour : {}",
            now_hms()
        );
        let markup = json!({
            "inline_keyboard": [[
                { "text": "🔄 Actualiser", "callback_data": "menu:queue" },
                { "text": "🏠 Menu principal", "callback_data": "menu:main" }
            ]]
        });
        return (text, markup);
    }

    let mut rows = Vec::new();
    for p in &items {
        let icon = match p.status.as_str() {
            "drafted" => "📝",
            "approved" => "✅",
            _ => "🆕",
        };
        let label = format!("{} #{} {} ({})", icon, p.id, p.company, p.domain);
        let short: String = label.chars().take(48).collect();
        rows.push(json!([{ "text": short, "callback_data": format!("prospect:open:{}", p.id) }]));
    }
    rows.push(json!([
        { "text": "🔄 Actualiser", "callback_data": "menu:queue" },
        { "text": "🏠 Menu principal", "callback_data": "menu:main" }
    ]));

    let text = format!(
        "📬 File d'attente ({} prospect(s))\nSélectionne un prospect pour voir l'aperçu, envoyer ou régénérer :\n\n🕒 Mis à jour : {}",
        items.len(),
        now_hms()
    );
    (text, json!({ "inline_keyboard": rows }))
}

fn build_draft_preview(prospect: &Prospect, cv_filename: &str, mx_note: &str) -> (String, Value) {
    let text = format!(
        "✉️ Aperçu candidature spontanée (#{} — {})\n\n\
         • Destinataire : {}\n\
         • Entreprise : {} ({})\n\
         • Secteur / Langue / Source : {} | {} | {}\n\
         • DNS MX : {}\n\
         • Pièce jointe : {}\n\n\
         📌 Objet : {}\n\n\
         {}\n\n\
         🕒 Mis à jour : {}",
        prospect.id,
        prospect.status,
        prospect.email,
        prospect.company,
        prospect.domain,
        prospect.sector,
        prospect.language.to_uppercase(),
        prospect.source,
        mx_note,
        cv_filename,
        prospect.subject,
        prospect.body,
        now_hms()
    );
    let markup = json!({
        "inline_keyboard": [
            [
                { "text": "✅ Envoyer", "callback_data": format!("prospect:send:{}", prospect.id) },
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

/// Applique le plafond quotidien et le délai de warm-up avant d'envoyer un prospect via SMTP.
async fn send_prospect_with_guards(
    db: &Arc<Mutex<SpontaneousDb>>,
    last_send_at: &Arc<Mutex<Option<Instant>>>,
    workspace_dir: &Path,
    prospect: &Prospect,
    enforce_warmup: bool,
) -> Result<String, String> {
    let today = today_ymd();
    let settings: SpontaneousSettings = {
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
        guard.get_settings().unwrap_or_default()
    };

    if enforce_warmup {
        let wait_opt = {
            let guard = last_send_at.lock().unwrap_or_else(|e| e.into_inner());
            guard.map(|prev| {
                let target_secs = mail::compute_warmup_delay_secs(
                    settings.min_delay_mins,
                    settings.max_delay_mins,
                );
                Duration::from_secs(target_secs).saturating_sub(prev.elapsed())
            })
        };
        if let Some(wait) = wait_opt
            && !wait.is_zero()
        {
            tokio::time::sleep(wait).await;
        }
    }

    // Re-vérifie la validité email + MX avant tout envoi SMTP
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
    {
        let mut last = last_send_at.lock().unwrap_or_else(|e| e.into_inner());
        *last = Some(Instant::now());
    }

    Ok(format!(
        "📤 Candidature envoyée !\n\n\
         • Entreprise : {} ({})\n\
         • Destinataire : {}\n\
         • Objet : {}\n\
         • Pièce jointe : {} ({} Ko)\n\
         🕒 {}",
        prospect.company,
        prospect.domain,
        prospect.email,
        prospect.subject,
        cv.attachment_filename,
        cv.size_bytes / 1024,
        now_hms()
    ))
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
    let last_send_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));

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
        "spontaneous_mail_agent actif sur Telegram (SQLite : {}, filtre user_id : {}, veille IMAP : {}s).",
        db_path_display,
        allowed_user_id.is_some(),
        IMAP_POLL_INTERVAL_SECS
    );

    // Tâche de fond IMAP toutes les 5 minutes
    {
        let db_bg = Arc::clone(&db);
        let client_bg = tg_client.clone();
        let tg_url_bg = tg_url.clone();
        let ws_bg = workspace_dir.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(IMAP_POLL_INTERVAL_SECS));
            interval.tick().await; // évite un poll immédiat avant la stabilisation réseau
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
                                let cv_res = mail::resolve_cv_attachment(&workspace_dir);
                                format!(
                                    "🧪 Résultat /test_mail\n\n\
                                     • SMTP : {}\n\
                                     • IMAP : {}\n\
                                     • CV PDF : {}\n\
                                     🕒 {}",
                                    match smtp_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    match imap_res {
                                        Ok(s) => format!("✅ {}", s),
                                        Err(e) => format!("❌ {}", e),
                                    },
                                    match cv_res {
                                        Ok(c) => format!(
                                            "✅ {} ({} Ko)",
                                            c.attachment_filename,
                                            c.size_bytes / 1024
                                        ),
                                        Err(e) => format!("⚠️ {}", e),
                                    },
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
                                "Usage : /add <domaine_ou_email> [secteur] [fr|en]\nExemple : /add rh@entreprise.ca MSSP fr",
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
                                "🔎 Validation syntaxique + DNS MX en cours pour `{}`...",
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
                            Ok(found) => {
                                let insert_res = {
                                    let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.insert_prospect(
                                        &found.company,
                                        &found.domain,
                                        &found.email,
                                        &found.sector,
                                        &found.language,
                                        &found.source,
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
                                                    "✅ Prospect #{} validé (MX OK : {}) — rédaction du brouillon via Ollama...",
                                                    p.id,
                                                    found.mx_hosts.first().map(String::as_str).unwrap_or("OK")
                                                ),
                                                None,
                                            )
                                            .await;

                                            match drafting::draft_outreach_email(&workspace_dir, &p)
                                                .await
                                            {
                                                Ok(draft) => {
                                                    println!(
                                                        "[drafting] Brouillon #{} généré par {} (repli={}).",
                                                        p.id, draft.model_used, draft.used_fallback
                                                    );
                                                    p.subject = draft.subject.clone();
                                                    p.body = draft.body.clone();
                                                    p.status = db::STATUS_DRAFTED.to_string();
                                                    let auto_on = {
                                                        let guard = db
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner());
                                                        let _ = guard.save_draft(
                                                            p.id,
                                                            &draft.subject,
                                                            &draft.body,
                                                        );
                                                        guard
                                                            .get_settings()
                                                            .map(|s| s.auto_send_enabled)
                                                            .unwrap_or(false)
                                                    };

                                                    if auto_on {
                                                        let res = send_prospect_with_guards(
                                                            &db,
                                                            &last_send_at,
                                                            &workspace_dir,
                                                            &p,
                                                            true,
                                                        )
                                                        .await;
                                                        let msg = match res {
                                                            Ok(ok) => ok,
                                                            Err(e) => format!(
                                                                "⚠️ Auto-envoi différé/bloqué : {}",
                                                                e
                                                            ),
                                                        };
                                                        send_tg_message(
                                                            &tg_client,
                                                            &tg_url,
                                                            allowed_chat_id,
                                                            &msg,
                                                            None,
                                                        )
                                                        .await;
                                                    } else {
                                                        let cv_name = mail::resolve_cv_attachment(
                                                            &workspace_dir,
                                                        )
                                                        .map(|c| c.attachment_filename)
                                                        .unwrap_or_else(|_| {
                                                            "CV introuvable".to_string()
                                                        });
                                                        let mx_note = format!(
                                                            "OK ({})",
                                                            found
                                                                .mx_hosts
                                                                .first()
                                                                .map(String::as_str)
                                                                .unwrap_or("valide")
                                                        );
                                                        let (preview, kb) = build_draft_preview(
                                                            &p, &cv_name, &mx_note,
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
                        let kws = rest.trim();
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
                        send_tg_message(
                            &tg_client,
                            &tg_url,
                            allowed_chat_id,
                            &format!("🔎 Prospection assistée en cours pour `{}` (SSRF-hardened + MX)...", kws),
                            None,
                        )
                        .await;
                        match discovery::discover_prospects(kws, 5).await {
                            Ok(found) if found.is_empty() => {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    "ℹ️ Aucune nouvelle entreprise avec adresse publique RH/carrières et MX valide trouvée pour ces mots-clés.",
                                    None,
                                )
                                .await;
                            }
                            Ok(found) => {
                                let mut added_lines = Vec::new();
                                for item in found {
                                    let inserted = {
                                        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.domain_exists(&item.domain).unwrap_or(false) {
                                            None
                                        } else {
                                            guard
                                                .insert_prospect(
                                                    &item.company,
                                                    &item.domain,
                                                    &item.email,
                                                    &item.sector,
                                                    &item.language,
                                                    &item.source,
                                                )
                                                .ok()
                                                .flatten()
                                        }
                                    };
                                    if let Some(pid) = inserted {
                                        added_lines.push(format!(
                                            "• #{} {} — {} (MX OK)",
                                            pid, item.company, item.email
                                        ));
                                    }
                                }
                                let summary = if added_lines.is_empty() {
                                    "ℹ️ Tous les domaines trouvés figuraient déjà dans spontaneous.db.".to_string()
                                } else {
                                    format!(
                                        "✅ {} nouveau(x) prospect(s) ajouté(s) dans la file (/queue) :\n{}",
                                        added_lines.len(),
                                        added_lines.join("\n")
                                    )
                                };
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &summary,
                                    None,
                                )
                                .await;
                            }
                            Err(e) => {
                                send_tg_message(
                                    &tg_client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &format!("❌ Erreur prospection : {}", e),
                                    None,
                                )
                                .await;
                            }
                        }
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
                            "open" | "regen" => {
                                if action == "regen" || prospect.body.trim().is_empty() {
                                    edit_tg_message(
                                        &tg_client,
                                        &tg_url,
                                        allowed_chat_id,
                                        message_id,
                                        &format!(
                                            "⏳ Rédaction « Zéro AI Slop » en cours pour {} ({})...\n🕒 {}",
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
                                            prospect.status = db::STATUS_DRAFTED.to_string();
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

                                let cv_name = mail::resolve_cv_attachment(&workspace_dir)
                                    .map(|c| c.attachment_filename)
                                    .unwrap_or_else(|_| "CV introuvable".to_string());
                                let mx_note =
                                    match discovery::verify_domain_mx(&prospect.domain).await {
                                        Ok(hosts) => format!(
                                            "OK ({})",
                                            hosts.first().map(String::as_str).unwrap_or("valide")
                                        ),
                                        Err(e) => format!("⚠️ {}", e),
                                    };
                                let (preview, kb) =
                                    build_draft_preview(&prospect, &cv_name, &mx_note);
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
                                    &last_send_at,
                                    &workspace_dir,
                                    &prospect,
                                    false,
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
}
