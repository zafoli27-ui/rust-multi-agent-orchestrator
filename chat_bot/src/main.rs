//! # chat_bot
//!
//! Assistant IA personnel sur Telegram connecté à Ollama en local
//! (`http://localhost:11434/api/chat`, modèle par défaut `huihui_ai/qwen3-abliterated:8b`).
//! Gère l'historique conversationnel en mémoire (`/clear`, `/help`), le nettoyage
//! des balises `<think>...</think>` et le découpage UTF-8 sécurisé des réponses longues.
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_CHAT_TOKEN` : jeton du bot Telegram dédié au chat.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique unique du chat autorisé.
//! - `OLLAMA_MODEL` *(optionnel)* : modèle Ollama à utiliser (défaut : `huihui_ai/qwen3-abliterated:8b`).
//!
//! ## Règles de sécurité
//! - Filtrage strict des messages entrants sur `TELEGRAM_CHAT_ID` (tout autre expéditeur est ignoré).
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens et secrets).
//! - Exécution détachée sans fenêtre console (`CREATE_NO_WINDOW`) lorsqu'il est piloté par `watchdog_bot`.

use serde_json::{json, Value};
use std::env;

/// Supprime le bloc <think>...</think> généré par Qwen 3 pour garder une réponse propre
fn strip_thinking(raw: &str) -> String {
    if let Some(end_idx) = raw.find("</think>") {
        raw[end_idx + "</think>".len()..].trim().to_string()
    } else {
        raw.trim().to_string()
    }
}

/// Découpe un texte long en morceaux de 4000 caractères max sans couper un caractère UTF-8
fn split_utf8(text: &str, max_chars: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut count = 0;

    for ch in text.chars() {
        current.push(ch);
        count += 1;
        if count >= max_chars {
            chunks.push(current);
            current = String::new();
            count = 0;
        }
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    let token = env::var("TELEGRAM_CHAT_TOKEN").expect("TELEGRAM_CHAT_TOKEN manquant dans .env");
    let allowed_chat_id = env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");
    let model = env::var("OLLAMA_MODEL")
        .unwrap_or_else(|_| "huihui_ai/qwen3-abliterated:8b".to_string());

    let client = reqwest::Client::new();
    let tg_url = format!("https://api.telegram.org/bot{}", token);
    let ollama_url = "http://localhost:11434/api/chat";

    let system_prompt = "Tu es un assistant IA personnel hébergé en local sur le PC de Zakaria. Réponds de façon claire, directe, structurée et sans blabla inutile.";

    let mut history: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt
    })];

    println!("chat_bot actif sur Telegram avec le modèle : {}", model);

    let mut offset: i64 = 0;
    loop {
        let res = client
            .get(format!("{}/getUpdates", tg_url))
            .query(&[("timeout", "30"), ("offset", &offset.to_string())])
            .send()
            .await;

        let updates: Value = match res {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(_) => continue,
            },
            Err(e) => {
                eprintln!("Erreur réseau Telegram : {}", e);
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                continue;
            }
        };

        if let Some(results) = updates["result"].as_array() {
            for update in results {
                if let Some(id) = update["update_id"].as_i64() {
                    offset = id + 1;
                }

                let Some(msg) = update.get("message") else {
                    continue;
                };

                if msg["chat"]["id"].to_string() != allowed_chat_id {
                    continue;
                }

                let Some(text) = msg["text"].as_str().map(str::trim) else {
                    continue;
                };

                if text.is_empty() {
                    continue;
                }

                match text {
                    "/start" | "/help" => {
                        let help_msg = "\u{1F916} *Assistant Local (Qwen 3 8B)*\n\nEnvoie n'importe quel message pour discuter.\n\n*Commandes :*\n\u{2022} `/clear` \u{2014} Effacer la mémoire de la conversation\n\u{2022} `/help` \u{2014} Afficher cette aide";
                        let _ = client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": help_msg,
                                "parse_mode": "Markdown"
                            }))
                            .send()
                            .await;
                        continue;
                    }
                    "/clear" => {
                        history.truncate(1);
                        let _ = client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": "\u{1F9F9} Mémoire effacée. Nouvelle conversation prête."
                            }))
                            .send()
                            .await;
                        continue;
                    }
                    _ => {}
                }

                let _ = client
                    .post(format!("{}/sendChatAction", tg_url))
                    .json(&json!({
                        "chat_id": allowed_chat_id,
                        "action": "typing"
                    }))
                    .send()
                    .await;

                history.push(json!({ "role": "user", "content": text }));

                let ollama_res = client
                    .post(ollama_url)
                    .json(&json!({
                        "model": model,
                        "messages": history,
                        "stream": false
                    }))
                    .send()
                    .await;

                let reply = match ollama_res {
                    Ok(resp) => match resp.json::<Value>().await {
                        Ok(data) => {
                            let raw = data["message"]["content"]
                                .as_str()
                                .unwrap_or("Erreur : réponse vide d'Ollama.");
                            strip_thinking(raw)
                        }
                        Err(e) => format!("Erreur lecture JSON Ollama : {}", e),
                    },
                    Err(e) => format!("Ollama injoignable (est-il lancé ?) : {}", e),
                };

                history.push(json!({ "role": "assistant", "content": reply }));

                for part in split_utf8(&reply, 4000) {
                    let _ = client
                        .post(format!("{}/sendMessage", tg_url))
                        .json(&json!({
                            "chat_id": allowed_chat_id,
                            "text": part
                        }))
                        .send()
                        .await;
                }
            }
        }
    }
}
