//! # job_agent
//!
//! Agent de veille et d'aide à la candidature sur Telegram pour le workspace `C:\Agents`.
//! Envoie des alertes d'offres avec boutons interactifs (`Postuler` / `Ignorer`) et traite
//! les retours utilisateur via les `callback_query` Telegram.
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_BOT_TOKEN` *(variable actuelle du prototype ; cible dédiée : `TELEGRAM_JOB_TOKEN`)* : jeton du bot Telegram.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique unique du chat autorisé.
//!
//! ## Règles de sécurité
//! - Filtrage obligatoire sur `TELEGRAM_CHAT_ID` pour toute interaction Telegram.
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens et secrets).
//! - Exécution détachée sans fenêtre console (`CREATE_NO_WINDOW`) lorsqu'il est piloté par `watchdog_bot`.
//! - Aucune exécution de commande PowerShell destructrice.

use serde_json::{json, Value};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    let token = env::var("TELEGRAM_BOT_TOKEN").expect("TELEGRAM_BOT_TOKEN manquant dans .env");
    let chat_id = env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");

    let client = reqwest::Client::new();
    let base_url = format!("https://api.telegram.org/bot{}", token);

    let payload = json!({
        "chat_id": chat_id,
        "text": "🛡️ *Nouvelle offre détectée (Test)*\n\n*Poste :* Analyste SOC Junior\n*Entreprise :* Exemple Cybersécurité\n*Score Qwen :* 9/10\n\nVeux-tu postuler ?",
        "parse_mode": "Markdown",
        "reply_markup": {
            "inline_keyboard": [[
                { "text": "✅ Postuler", "callback_data": "apply_test_1" },
                { "text": "❌ Ignorer", "callback_data": "ignore_test_1" }
            ]]
        }
    });

    let res = client
        .post(format!("{}/sendMessage", base_url))
        .json(&payload)
        .send()
        .await?;

    if !res.status().is_success() {
        eprintln!("Erreur Telegram : {}", res.text().await?);
        return Ok(());
    }

    println!("Message envoyé sur Telegram ! Clique sur un bouton dans l'app...");

    let mut offset: i64 = 0;
    loop {
        let updates: Value = client
            .get(format!("{}/getUpdates", base_url))
            .query(&[("timeout", "30"), ("offset", &offset.to_string())])
            .send()
            .await?
            .json()
            .await?;

        if let Some(results) = updates["result"].as_array() {
            for update in results {
                if let Some(id) = update["update_id"].as_i64() {
                    offset = id + 1;
                }

                if let Some(cb) = update.get("callback_query") {
                    let data = cb["data"].as_str().unwrap_or("");
                    let cb_id = cb["id"].as_str().unwrap_or("");

                    let _ = client
                        .post(format!("{}/answerCallbackQuery", base_url))
                        .json(&json!({ "callback_query_id": cb_id }))
                        .send()
                        .await;

                    let reply = match data {
                        "apply_test_1" => "🚀 Action reçue : Lancement de la candidature !",
                        "ignore_test_1" => "🗑️ Action reçue : Offre ignorée.",
                        _ => "Action inconnue.",
                    };

                    println!("{}", reply);

                    let _ = client
                        .post(format!("{}/sendMessage", base_url))
                        .json(&json!({ "chat_id": chat_id, "text": reply }))
                        .send()
                        .await;
                }
            }
        }
    }
}