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
//! - `TELEGRAM_CHAT_ID` : identifiant numérique (`i64`) du chat autorisé.
//! - `TELEGRAM_USER_ID` *(optionnel, recommandé)* : identifiant numérique (`i64`) de l'utilisateur autorisé (`from.id`).
//! - `OLLAMA_MODEL` *(optionnel)* : modèle Ollama à utiliser (défaut : `huihui_ai/qwen3-abliterated:8b`).
//! - `OLLAMA_URL` *(optionnel)* : endpoint `/api/chat` Ollama (défaut : `http://localhost:11434/api/chat`).
//! - `OLLAMA_NUM_CTX` *(optionnel)* : taille du contexte en tokens (défaut : `8192`).
//! - `OLLAMA_TEMPERATURE` *(optionnel)* : température de génération (défaut : `0.6`).
//! - `ASSISTANT_SYSTEM_PROMPT` *(optionnel)* : prompt système personnalisé.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` (`TELEGRAM_CHAT_ID`) et `from.id` (`TELEGRAM_USER_ID` si configuré).
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens, URLs avec token).
//! - Exécution détachée sans fenêtre console (`CREATE_NO_WINDOW`) lorsqu'il est piloté par `watchdog_bot`.

use serde_json::{Value, json};
use std::env;
use std::path::Path;
use std::time::Duration;

const MAX_HISTORY_MESSAGES: usize = 20;

/// Retourne une description sanitisée d'une erreur `reqwest` sans jamais exposer l'URL ni le token.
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
        return "réponse JSON/corps illisible".to_string();
    }
    "erreur HTTP/réseau".to_string()
}

/// Valide de manière numérique stricte (`i64`) qu'un message Telegram provient du chat
/// et (si configuré) de l'utilisateur autorisés.
fn is_authorized_message(msg: &Value, allowed_chat_id: i64, allowed_user_id: Option<i64>) -> bool {
    let chat_ok = msg["chat"]["id"].as_i64() == Some(allowed_chat_id);
    if !chat_ok {
        return false;
    }
    match allowed_user_id {
        Some(expected_uid) => msg["from"]["id"].as_i64() == Some(expected_uid),
        None => true,
    }
}

/// Supprime le bloc `<think>...</think>` généré par Qwen 3 pour garder une réponse propre.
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

/// Conserve le prompt système et les N derniers messages pour éviter de saturer le contexte.
fn trim_history(history: &mut Vec<Value>) {
    if history.len() > MAX_HISTORY_MESSAGES + 1 {
        let excess = history.len() - (MAX_HISTORY_MESSAGES + 1);
        history.drain(1..=excess);
    }
}

/// Découpe un texte long en morceaux de `max_chars` caractères max sans couper un caractère UTF-8.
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

    let model =
        env::var("OLLAMA_MODEL").unwrap_or_else(|_| "huihui_ai/qwen3-abliterated:8b".to_string());
    let ollama_url =
        env::var("OLLAMA_URL").unwrap_or_else(|_| "http://localhost:11434/api/chat".to_string());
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

    let base_system_prompt = env::var("ASSISTANT_SYSTEM_PROMPT").unwrap_or_else(|_| {
        "Tu es un assistant IA personnel hébergé en local. \
        Réponds en français par défaut (sauf si l'utilisateur écrit dans une autre langue), \
        de façon claire, précise, structurée et concise. \
        Ne devine pas et n'invente jamais de faits : si une information manque ou est incertaine, dis-le clairement. \
        Pour le code ou les étapes techniques, donne des instructions concrètes et directement applicables."
            .to_string()
    });
    let skills_max_chars: Option<usize> = env::var("SKILLS_MAX_CHARS")
        .ok()
        .and_then(|v| v.trim().parse().ok());
    let runtime_skills =
        skill_loader::load_runtime_prompt_block("chat_bot", "chat_reply", skills_max_chars);
    let active_skills_label = if runtime_skills.loaded_ids.is_empty() {
        "aucun".to_string()
    } else {
        runtime_skills.loaded_ids.join(", ")
    };
    let system_prompt = skill_loader::compose_system_prompt(&base_system_prompt, &runtime_skills);

    let mut history: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt
    })];

    println!(
        "chat_bot actif sur Telegram (modèle : {}, num_ctx : {}, temp : {}, filtre user_id : {}, skills : {} [{} chars])",
        model,
        num_ctx,
        temperature,
        allowed_user_id.is_some(),
        active_skills_label,
        runtime_skills.total_chars
    );

    let mut offset: i64 = 0;
    loop {
        let res = tg_client
            .get(format!("{}/getUpdates", tg_url))
            .query(&[("timeout", "30"), ("offset", &offset.to_string())])
            .send()
            .await;

        let updates: Value = match res {
            Ok(r) if r.status().is_success() => match r.json().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "Erreur décodage réponse Telegram ({}), pause 2s.",
                        sanitize_reqwest_error(&e)
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
            Ok(r) => {
                eprintln!(
                    "Erreur HTTP Telegram getUpdates (HTTP {}), pause 3s.",
                    r.status().as_u16()
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
            Err(e) => {
                eprintln!(
                    "Erreur réseau Telegram ({}), pause 3s.",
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

                let Some(msg) = update.get("message") else {
                    continue;
                };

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

                if text.is_empty() {
                    continue;
                }

                match text {
                    "/start" | "/help" => {
                        let help_msg = format!(
                            "\u{1F916} *Assistant IA (`{}`)*\n\nEnvoie n'importe quel message pour discuter.\n\n*Commandes :*\n\u{2022} `/info` \u{2014} Afficher le modèle et le contexte actif\n\u{2022} `/clear` \u{2014} Effacer la mémoire de la conversation\n\u{2022} `/help` \u{2014} Afficher cette aide",
                            model
                        );
                        if let Err(e) = tg_client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": help_msg,
                                "parse_mode": "Markdown"
                            }))
                            .send()
                            .await
                        {
                            eprintln!("Erreur sendMessage ({})", sanitize_reqwest_error(&e));
                        }
                        continue;
                    }
                    "/info" => {
                        let info_msg = format!(
                            "\u{2139}\u{FE0F} *Configuration active*\n\u{2022} Modèle : `{}`\n\u{2022} Contexte (`num_ctx`) : `{}`\n\u{2022} Température : `{}`\n\u{2022} Skills runtime : `{}` (`{}` car.)\n\u{2022} Messages en mémoire : `{}/{}`",
                            model,
                            num_ctx,
                            temperature,
                            active_skills_label,
                            runtime_skills.total_chars,
                            history.len().saturating_sub(1),
                            MAX_HISTORY_MESSAGES
                        );
                        if let Err(e) = tg_client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": info_msg,
                                "parse_mode": "Markdown"
                            }))
                            .send()
                            .await
                        {
                            eprintln!("Erreur sendMessage ({})", sanitize_reqwest_error(&e));
                        }
                        continue;
                    }
                    "/clear" => {
                        history.truncate(1);
                        if let Err(e) = tg_client
                            .post(format!("{}/sendMessage", tg_url))
                            .json(&json!({
                                "chat_id": allowed_chat_id,
                                "text": "\u{1F9F9} Mémoire effacée. Nouvelle conversation prête."
                            }))
                            .send()
                            .await
                        {
                            eprintln!("Erreur sendMessage ({})", sanitize_reqwest_error(&e));
                        }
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
                        Err(e) => (
                            format!(
                                "Erreur lecture JSON Ollama ({}).",
                                sanitize_reqwest_error(&e)
                            ),
                            false,
                        ),
                    },
                    Ok(resp) => (
                        format!("Erreur HTTP Ollama (HTTP {}).", resp.status().as_u16()),
                        false,
                    ),
                    Err(e) => (
                        format!("Ollama injoignable ({}).", sanitize_reqwest_error(&e)),
                        false,
                    ),
                };

                if ok {
                    history.push(json!({ "role": "assistant", "content": reply }));
                    trim_history(&mut history);
                } else {
                    history.pop();
                }

                for part in split_utf8(&reply, 4000) {
                    if let Err(e) = tg_client
                        .post(format!("{}/sendMessage", tg_url))
                        .json(&json!({
                            "chat_id": allowed_chat_id,
                            "text": part
                        }))
                        .send()
                        .await
                    {
                        eprintln!("Erreur sendMessage ({})", sanitize_reqwest_error(&e));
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
    fn auth_message_validates_chat_id_and_optional_user_id() {
        let valid_msg = json!({
            "chat": { "id": 123456789_i64 },
            "from": { "id": 987654321_i64 }
        });
        assert!(is_authorized_message(&valid_msg, 123456789, None));
        assert!(is_authorized_message(
            &valid_msg,
            123456789,
            Some(987654321)
        ));
        assert!(!is_authorized_message(
            &valid_msg,
            123456789,
            Some(111111111)
        ));
        assert!(!is_authorized_message(
            &valid_msg,
            999999999,
            Some(987654321)
        ));

        let missing_from = json!({ "chat": { "id": 123456789_i64 } });
        assert!(is_authorized_message(&missing_from, 123456789, None));
        assert!(!is_authorized_message(
            &missing_from,
            123456789,
            Some(987654321)
        ));

        let string_id = json!({ "chat": { "id": "123456789" }, "from": { "id": 987654321_i64 } });
        assert!(!is_authorized_message(
            &string_id,
            123456789,
            Some(987654321)
        ));
    }

    #[test]
    fn strip_thinking_removes_think_block() {
        assert_eq!(
            strip_thinking("<think>raisonnement</think>Réponse finale"),
            "Réponse finale"
        );
        assert_eq!(strip_thinking("Réponse directe"), "Réponse directe");
    }

    #[test]
    fn split_utf8_preserves_multibyte_chars() {
        let chunks = split_utf8("ééééé", 2);
        assert_eq!(chunks, vec!["éé", "éé", "é"]);
    }
}
