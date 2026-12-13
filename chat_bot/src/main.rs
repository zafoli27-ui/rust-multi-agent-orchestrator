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
//! - `OLLAMA_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud primaire Ollama (ex. tour RX 7900 XT).
//! - `OLLAMA_MODEL` *(optionnel, défaut `qwen4-agent:stable`)* : modèle primaire Ollama.
//! - `OLLAMA_FALLBACK_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud de repli local (ROG).
//! - `OLLAMA_FALLBACK_MODEL` *(optionnel, défaut `huihui_ai/qwen3-abliterated:8b`)* : modèle de repli local.
//! - `OLLAMA_NUM_CTX` *(optionnel, défaut `16384`)* : taille du contexte primaire en tokens.
//! - `OLLAMA_TIMEOUT_SECS` *(optionnel, défaut `300`)* : délai maximal par requête `/api/chat`.
//! - `OLLAMA_TEMPERATURE` *(optionnel)* : température de génération (défaut : `0.6`).
//! - `ASSISTANT_SYSTEM_PROMPT` *(optionnel)* : prompt système personnalisé.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` (`TELEGRAM_CHAT_ID`) et `from.id` (`TELEGRAM_USER_ID` si configuré).
//! - Interdiction stricte de logger ou d'exposer le contenu de `.env` (tokens, URLs avec token).
//! - Exécution détachée sans fenêtre console (`CREATE_NO_WINDOW`) lorsqu'il est piloté par `watchdog_bot`.

use ollama_client::{ChatRequestOptions, OllamaConfig, ThinkLevel};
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

/// Choisit le niveau natif `think` (`"medium"` ou `"high"`) selon la complexité de la requête.
fn select_chat_think_level(text: &str) -> ThinkLevel {
    let lower = text.to_lowercase();
    let is_complex = text.chars().count() >= 180
        || [
            "architecture",
            "analyse",
            "compare",
            "debug",
            "optimis",
            "explique en détail",
            "pourquoi",
            "sécurité",
            "rust",
        ]
        .iter()
        .any(|kw| lower.contains(kw));
    if is_complex {
        ThinkLevel::High
    } else {
        ThinkLevel::Medium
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
    let mut loaded_env = false;
    for candidate in [
        Path::new(".env"),
        Path::new("C:/Agents/.env"),
        Path::new("../.env"),
    ] {
        if candidate.exists() && dotenvy::from_path_override(candidate).is_ok() {
            loaded_env = true;
            break;
        }
    }
    if !loaded_env {
        dotenvy::dotenv().ok();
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

    let ollama_cfg = OllamaConfig::from_env();
    let temperature: f64 = env::var("OLLAMA_TEMPERATURE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.6);

    let tg_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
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
    let mut last_route = "aucune requête traitée".to_string();

    println!(
        "chat_bot actif sur Telegram (primaire : {} [num_ctx={}], repli : {} [num_ctx={}], timeout : {}s, temp : {}, filtre user_id : {}, skills : {} [{} chars])",
        ollama_cfg.primary_model,
        ollama_cfg.num_ctx,
        ollama_cfg.fallback_model,
        ollama_cfg.fallback_num_ctx,
        ollama_cfg.timeout_secs,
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
                            "\u{1F916} *Assistant IA (`{}` / repli `{}`)*\n\nEnvoie n'importe quel message pour discuter.\n\n*Commandes :*\n\u{2022} `/info` \u{2014} Afficher les nœuds, modèles et contexte actif\n\u{2022} `/clear` \u{2014} Effacer la mémoire de la conversation\n\u{2022} `/help` \u{2014} Afficher cette aide",
                            ollama_cfg.primary_model, ollama_cfg.fallback_model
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
                            "\u{2139}\u{FE0F} *Configuration active*\n\u{2022} Primaire : `{}` (`num_ctx={}`, timeout `{}`s)\n\u{2022} Repli local : `{}` (`num_ctx={}`)\n\u{2022} Dernière route : `{}`\n\u{2022} Température : `{}`\n\u{2022} Skills runtime : `{}` (`{}` car.)\n\u{2022} Messages en mémoire : `{}/{}`",
                            ollama_cfg.primary_model,
                            ollama_cfg.num_ctx,
                            ollama_cfg.timeout_secs,
                            ollama_cfg.fallback_model,
                            ollama_cfg.fallback_num_ctx,
                            last_route,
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

                let think_level = select_chat_think_level(text);
                let req_opts = ChatRequestOptions::conversational(
                    ollama_cfg.num_ctx,
                    temperature,
                    think_level,
                );

                let (reply, ok) =
                    match ollama_client::chat_with_fallback(&ollama_cfg, &history, &req_opts).await
                    {
                        Ok(res) => {
                            last_route = format!("{} ({})", res.node_role.label(), res.model);
                            (strip_thinking(&res.content), true)
                        }
                        Err(e) => (format!("Ollama indisponible ({}).", e), false),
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
    fn chat_think_level_escalates_for_complex_queries() {
        assert_eq!(select_chat_think_level("Salut !"), ThinkLevel::Medium);
        assert_eq!(
            select_chat_think_level("Analyse cette architecture Rust en détail"),
            ThinkLevel::High
        );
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
