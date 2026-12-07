//! # chat_bot
//!
//! Assistant IA personnel sur Telegram connecté à Ollama (en local par défaut sur
//! `http://localhost:11434/api/chat` ou sur un serveur distant configuré via `OLLAMA_URL`,
//! modèle par défaut `huihui_ai/qwen3-abliterated:8b`).
//! Gère une fenêtre glissante d'historique conversationnel en mémoire (`/clear`, `/help`,
//! `/info`), le nettoyage des balises `<think>...</think>`, les paramètres d'inférence
//! optimisés (`num_ctx`, `temperature`, `top_p`, `top_k`) et le découpage UTF-8 sécurisé
//! des réponses longues.
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_CHAT_TOKEN` : jeton du bot Telegram dédié au chat.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique unique du chat autorisé.
//! - `OLLAMA_MODEL` *(optionnel)* : modèle Ollama à utiliser (défaut : `huihui_ai/qwen3-abliterated:8b`).
//! - `OLLAMA_URL` *(optionnel)* : endpoint `/api/chat` Ollama (défaut : `http://localhost:11434/api/chat`).
//! - `OLLAMA_NUM_CTX` *(optionnel)* : taille du contexte en tokens (défaut : `8192`).
//! - `OLLAMA_TEMPERATURE` *(optionnel)* : température de génération (défaut : `0.6`).
//! - `ASSISTANT_SYSTEM_PROMPT` *(optionnel)* : prompt système personnalisé.
//!
//! ## Règles de sécurité
//! - Filtrage strict des messages entrants sur `TELEGRAM_CHAT_ID` (tout autre expéditeur est ignoré).
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens et secrets).
//! - Exécution détachée sans fenêtre console (`CREATE_NO_WINDOW`) lorsqu'il est piloté par `watchdog_bot`.

use serde_json::{json, Value};
use std::env;
use std::path::Path;
use std::time::Duration;

const MAX_HISTORY_MESSAGES: usize = 20;

/// Supprime le bloc <think>...</think> généré par Qwen 3 pour garder une réponse propre
fn strip_thinking(raw: &str) -> String {
    let cleaned = if let Some(end_idx) = raw.find("</think>") {
        raw[end_idx + "</think>".len()..].trim()
    } else if let Some(start_idx) = raw.find("<think>") {
        raw[..start_idx].trim()
    } else {
        raw.trim()
    };

    if cleaned.is_empty() {
        "Réponse vide après filtrage. Reformule ta demande ou utilise /clear.".to_string()
    } else {
        cleaned.to_string()
    }
}

/// Conserve le prompt système et les N derniers messages pour éviter de saturer le contexte
fn trim_history(history: &mut Vec<Value>) {
    if history.len() > MAX_HISTORY_MESSAGES + 1 {
        let excess = history.len() - (MAX_HISTORY_MESSAGES + 1);
        history.drain(1..=excess);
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
    if env::var("TELEGRAM_CHAT_TOKEN").is_err() && Path::new("C:/Agents/.env").exists() {
        dotenvy::from_path("C:/Agents/.env").ok();
    }
    if env::var("TELEGRAM_CHAT_TOKEN").is_err() && Path::new("../.env").exists() {
        dotenvy::from_filename("../.env").ok();
    }

    let token = env::var("TELEGRAM_CHAT_TOKEN").expect("TELEGRAM_CHAT_TOKEN manquant dans .env");
    let allowed_chat_id = env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");
    let model = env::var("OLLAMA_MODEL")
        .unwrap_or_else(|_| "huihui_ai/qwen3-abliterated:8b".to_string());
    let ollama_url = env::var("OLLAMA_URL")
        .unwrap_or_else(|_| "http://localhost:11434/api/chat".to_string());
    let num_ctx: u32 = env::var("OLLAMA_NUM_CTX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8192);
    let temperature: f64 = env::var("OLLAMA_TEMPERATURE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.6);

    let tg_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()?;
    let ollama_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .build()?;
    let tg_url = format!("https://api.telegram.org/bot{}", token);

    let system_prompt = env::var("ASSISTANT_SYSTEM_PROMPT").unwrap_or_else(|_| {
        "Tu es un assistant IA personnel hébergé en local. \
        Réponds en français par défaut (sauf si l'utilisateur écrit dans une autre langue), \
        de façon claire, précise, structurée et concise. \
        Ne devine pas et n'invente jamais de faits : si une information manque ou est incertaine, dis-le clairement. \
        Pour le code ou les étapes techniques, donne des instructions concrètes et directement applicables."
            .to_string()
    });

    let mut history: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt
    })];

    println!(
        "chat_bot actif sur Telegram (modèle : {}, num_ctx : {}, temp : {})",
        model, num_ctx, temperature
    );

    let mut offset: i64 = 0;
    loop {
        let res = tg_client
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
                tokio::time::sleep(Duration::from_secs(3)).await;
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
                        let help_msg = format!(
                            "\u{1F916} *Assistant IA (`{}`)*\n\nEnvoie n'importe quel message pour discuter.\n\n*Commandes :*\n\u{2022} `/info` \u{2014} Afficher le modèle et le contexte actif\n\u{2022} `/clear` \u{2014} Effacer la mémoire de la conversation\n\u{2022} `/help` \u{2014} Afficher cette aide",
                            model
                        );
                        let _ = tg_client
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
                    "/info" => {
                        let info_msg = format!(
                            "\u{2139}\u{FE0F} *Configuration active*\n\u{2022} Modèle : `{}`\n\u{2022} Contexte (`num_ctx`) : `{}`\n\u{2022} Température : `{}`\n\u{2022} Messages en mémoire : `{}/{}`",
                            model,
                            num_ctx,
                            temperature,
                            history.len().saturating_sub(1),
                            MAX_HISTORY_MESSAGES
                        );
                        let _ = tg_client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": info_msg,
                                "parse_mode": "Markdown"
                            }))
                            .send()
                            .await;
                        continue;
                    }
                    "/clear" => {
                        history.truncate(1);
                        let _ = tg_client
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

                let _ = tg_client
                    .post(format!("{}/sendChatAction", tg_url))
                    .json(&json!({
                        "chat_id": allowed_chat_id,
                        "action": "typing"
                    }))
                    .send()
                    .await;

                history.push(json!({ "role": "user", "content": text }));
                trim_history(&mut history);

                let ollama_res = ollama_client
                    .post(&ollama_url)
                    .json(&json!({
                        "model": model,
                        "messages": history,
                        "stream": false,
                        "options": {
                            "num_ctx": num_ctx,
                            "temperature": temperature,
                            "top_p": 0.95,
                            "top_k": 20,
                            "repeat_penalty": 1.05
                        }
                    }))
                    .send()
                    .await;

                let (reply, ok) = match ollama_res {
                    Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                        Ok(data) => {
                            let raw = data["message"]["content"]
                                .as_str()
                                .unwrap_or("Erreur : réponse vide d'Ollama.");
                            (strip_thinking(raw), true)
                        }
                        Err(e) => (format!("Erreur lecture JSON Ollama : {}", e), false),
                    },
                    Ok(resp) => (
                        format!("Erreur HTTP Ollama ({}).", resp.status()),
                        false,
                    ),
                    Err(e) => (format!("Ollama injoignable (est-il lancé ?) : {}", e), false),
                };

                if ok {
                    history.push(json!({ "role": "assistant", "content": reply }));
                    trim_history(&mut history);
                } else {
                    history.pop();
                }

                for part in split_utf8(&reply, 4000) {
                    let _ = tg_client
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
