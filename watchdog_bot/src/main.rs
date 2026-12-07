//! # watchdog_bot
//!
//! Superviseur Telegram interactif du workspace `C:\Agents` (Inline Keyboards,
//! navigation via `editMessageText` et confirmation explicite pour `/shutdown_watchdog`).
//! Fournit le suivi des performances système (CPU via `sysinfo`, RAM, disque, GPU via
//! `nvidia-smi`, statut HTTP d'Ollama sur le port `11434`) et le contrôle des processus
//! `chat_bot.exe` et `job_agent.exe` (Démarrer, Arrêter, Redémarrer, Statut).
//! Conçu pour tourner au démarrage via la tâche planifiée `WatchdogBotAutostart` (`SYSTEM`).
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_WATCH_TOKEN` (repli sur `TELEGRAM_BOT_TOKEN`) : jeton du bot Telegram Watchdog.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique unique du chat autorisé.
//!   *(Chargement automatique depuis `.env`, `C:/Agents/.env` ou `../.env`.)*
//!
//! ## Règles de sécurité
//! - Filtrage strict des messages et `callback_query` sur `TELEGRAM_CHAT_ID`.
//! - Interdiction stricte de logger ou d'exposer les valeurs secrètes de `.env`.
//! - Lancement détaché des processus enfants Windows avec le drapeau `CREATE_NO_WINDOW` (`0x08000000`).
//! - Aucune exécution de commande PowerShell destructrice (`Remove-Item -Recurse`, `Format-Volume`, `Stop-Computer`, etc.).

use serde_json::{json, Value};
use std::env;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command as StdCommand;
use sysinfo::{Disks, System};

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn find_executable(name: &str) -> String {
    let candidates = vec![
        format!("./target/release/{}", name),
        format!("../target/release/{}", name),
        format!("./{}", name),
        format!("../{}", name),
        format!("C:/Agents/target/release/{}", name),
        format!("C:/Agents/chat_bot/target/release/{}", name),
        format!("C:/Agents/job_agent/target/release/{}", name),
    ];
    for path in candidates {
        if Path::new(&path).exists() {
            return path;
        }
    }
    name.to_string()
}

fn is_process_running(exe_name: &str) -> bool {
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    for (_pid, proc) in sys.processes() {
        let name = proc.name();
        if name.eq_ignore_ascii_case(exe_name) {
            return true;
        }
    }
    false
}

fn stop_process(exe_name: &str) -> Result<String, String> {
    let output = StdCommand::new("taskkill")
        .args(&["/f", "/im", exe_name])
        .output();
    match output {
        Ok(res) => {
            if res.status.success() {
                Ok(format!("🛑 Processus {} arrêté avec succès.", exe_name))
            } else {
                Ok(format!("ℹ️ Le processus {} n'était pas en cours d'exécution.", exe_name))
            }
        }
        Err(e) => Err(format!("Erreur lors de l'arrêt de {} : {}", exe_name, e)),
    }
}

fn start_process(exe_name: &str) -> Result<String, String> {
    let path = find_executable(exe_name);
    let target = if Path::new(&path).exists() { &path } else { exe_name };

    let res = StdCommand::new(target)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    match res {
        Ok(_) => Ok(format!("▶️ Processus {} démarré en arrière-plan (CREATE_NO_WINDOW).", exe_name)),
        Err(e) => Err(format!("Erreur au démarrage de {} : {}", exe_name, e)),
    }
}

async fn get_performance_stats() -> String {
    let mut sys = System::new_all();
    sys.refresh_all();
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    sys.refresh_cpu_usage();

    let cpu_usage = sys.global_cpu_usage();
    let total_ram = sys.total_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_ram = sys.used_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    let ram_percent = if total_ram > 0.0 { (used_ram / total_ram) * 100.0 } else { 0.0 };

    let disks = Disks::new_with_refreshed_list();
    let mut disk_info = "Disque: Non disponible".to_string();
    for disk in disks.list() {
        let mount = disk.mount_point().to_string_lossy();
        let total = disk.total_space() as f64 / (1024.0 * 1024.0 * 1024.0);
        let avail = disk.available_space() as f64 / (1024.0 * 1024.0 * 1024.0);
        let used = total - avail;
        if mount.starts_with("C") || mount == "/" {
            disk_info = format!("Disque {}: {:.1} Go / {:.1} Go utilisés ({:.1} Go libres)", mount, used, total, avail);
            break;
        }
    }

    let gpu_info = match StdCommand::new("nvidia-smi")
        .args(&["--query-gpu=utilization.gpu,memory.used,memory.total", "--format=csv,noheader,nounits"])
        .output()
    {
        Ok(output) if output.status.success() => {
            let out_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
            format!("GPU (NVIDIA): {} % util", out_str)
        }
        _ => "GPU: Non détecté / Non NVIDIA".to_string(),
    };

    let client = reqwest::Client::new();
    let ollama_status = match client.get("http://localhost:11434/").send().await {
        Ok(res) if res.status().is_success() => "🟢 En ligne (Port 11434)",
        _ => "🔴 Hors ligne / Injoignable",
    };

    format!(
        "📊 *Statistiques du Système (Watchdog)*\n\n\
        🖥️ *CPU :* {:.1} %\n\
        🧠 *RAM :* {:.2} Go / {:.2} Go ({:.1}%)\n\
        💾 *{disk_info}*\n\
        🎮 *{gpu_info}*\n\
        🤖 *Ollama :* {}\n",
        cpu_usage, used_ram, total_ram, ram_percent, ollama_status
    )
}

fn get_main_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "📊 Performances", "callback_data": "menu_perf"}],
            [{"text": "🤖 Gérer chat_bot", "callback_data": "menu_chat"}],
            [{"text": "💼 Gérer job_agent", "callback_data": "menu_job"}],
            [{"text": "🔴 Arrêter Watchdog", "callback_data": "confirm_shutdown"}]
        ]
    })
}

fn get_perf_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "🔄 Actualiser", "callback_data": "menu_perf"}],
            [{"text": "⬅️ Retour", "callback_data": "menu_main"}]
        ]
    })
}

fn get_bot_menu(bot_name: &str) -> Value {
    let start_cb = format!("action_start_{}", bot_name);
    let stop_cb = format!("action_stop_{}", bot_name);
    let restart_cb = format!("action_restart_{}", bot_name);
    let status_cb = format!("action_status_{}", bot_name);

    json!({
        "inline_keyboard": [
            [{"text": "▶️ Démarrer", "callback_data": start_cb}, {"text": "⏹️ Arrêter", "callback_data": stop_cb}],
            [{"text": "🔄 Redémarrer", "callback_data": restart_cb}, {"text": "ℹ️ Statut", "callback_data": status_cb}],
            [{"text": "⬅️ Retour", "callback_data": "menu_main"}]
        ]
    })
}

fn get_shutdown_confirm_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "✅ Oui, éteindre le Watchdog", "callback_data": "do_shutdown"}],
            [{"text": "❌ Annuler", "callback_data": "menu_main"}]
        ]
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    dotenvy::from_path("C:/Agents/.env").ok();
    if env::var("TELEGRAM_WATCH_TOKEN").is_err() && Path::new("../.env").exists() {
        dotenvy::from_filename("../.env").ok();
    }

    let token = env::var("TELEGRAM_WATCH_TOKEN")
        .or_else(|_| env::var("TELEGRAM_BOT_TOKEN"))
        .expect("TELEGRAM_WATCH_TOKEN ou TELEGRAM_BOT_TOKEN manquant dans .env");
    let allowed_chat_id = env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");

    let client = reqwest::Client::new();
    let tg_url = format!("https://api.telegram.org/bot{}", token);

    println!("watchdog_bot actif sur Telegram.");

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

                if let Some(msg) = update.get("message") {
                    if msg["chat"]["id"].to_string() != allowed_chat_id {
                        continue;
                    }
                    if let Some(text) = msg["text"].as_str().map(str::trim) {
                        match text {
                            "/start" | "/menu" => {
                                let _ = client
                                    .post(format!("{}/sendMessage", tg_url))
                                    .json(&json!({
                                        "chat_id": allowed_chat_id,
                                        "text": "🛡️ *Watchdog Bot - Panneau de Contrôle*\n\nSélectionne une option ci-dessous :",
                                        "parse_mode": "Markdown",
                                        "reply_markup": get_main_menu()
                                    }))
                                    .send()
                                    .await;
                            }
                            "/perf" => {
                                let stats = get_performance_stats().await;
                                let _ = client
                                    .post(format!("{}/sendMessage", tg_url))
                                    .json(&json!({
                                        "chat_id": allowed_chat_id,
                                        "text": stats,
                                        "parse_mode": "Markdown",
                                        "reply_markup": get_perf_menu()
                                    }))
                                    .send()
                                    .await;
                            }
                            "/shutdown_watchdog" => {
                                let _ = client
                                    .post(format!("{}/sendMessage", tg_url))
                                    .json(&json!({
                                        "chat_id": allowed_chat_id,
                                        "text": "⚠️ Es-tu sûr de vouloir éteindre complètement le Watchdog ?",
                                        "parse_mode": "Markdown",
                                        "reply_markup": get_shutdown_confirm_menu()
                                    }))
                                    .send()
                                    .await;
                            }
                            _ => {
                                let _ = client
                                    .post(format!("{}/sendMessage", tg_url))
                                    .json(&json!({
                                        "chat_id": allowed_chat_id,
                                        "text": "Commande inconnue. Utilise /menu ou /start.",
                                        "reply_markup": get_main_menu()
                                    }))
                                    .send()
                                    .await;
                            }
                        }
                    }
                }

                if let Some(cb) = update.get("callback_query") {
                    let data = cb["data"].as_str().unwrap_or("");
                    let cb_id = cb["id"].as_str().unwrap_or("");
                    let chat_id = cb["message"]["chat"]["id"].to_string();
                    let message_id = cb["message"]["message_id"].as_i64().unwrap_or(0);

                    if chat_id != allowed_chat_id {
                        continue;
                    }

                    let _ = client
                        .post(format!("{}/answerCallbackQuery", tg_url))
                        .json(&json!({ "callback_query_id": cb_id }))
                        .send()
                        .await;

                    match data {
                        "menu_main" => {
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": "🛡️ *Watchdog Bot - Panneau de Contrôle*\n\nSélectionne une option ci-dessous :",
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_main_menu()
                                }))
                                .send()
                                .await;
                        }
                        "menu_perf" => {
                            let stats = get_performance_stats().await;
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": stats,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_perf_menu()
                                }))
                                .send()
                                .await;
                        }
                        "menu_chat" => {
                            let running = is_process_running("chat_bot.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("🤖 *Gestion de chat_bot*\n\nStatut actuel : {}\n\nChoisis une action :", status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("chat")
                                }))
                                .send()
                                .await;
                        }
                        "menu_job" => {
                            let running = is_process_running("job_agent.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("💼 *Gestion de job_agent*\n\nStatut actuel : {}\n\nChoisis une action :", status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("job")
                                }))
                                .send()
                                .await;
                        }
                        "action_start_chat" => {
                            let msg_res = start_process("chat_bot.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => m,
                                Err(e) => e,
                            };
                            let running = is_process_running("chat_bot.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("🤖 *Gestion de chat_bot*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("chat")
                                }))
                                .send()
                                .await;
                        }
                        "action_stop_chat" => {
                            let msg_res = stop_process("chat_bot.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => m,
                                Err(e) => e,
                            };
                            let running = is_process_running("chat_bot.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("🤖 *Gestion de chat_bot*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("chat")
                                }))
                                .send()
                                .await;
                        }
                        "action_restart_chat" => {
                            let _ = stop_process("chat_bot.exe");
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            let msg_res = start_process("chat_bot.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => format!("🔄 Redémarré : {}", m),
                                Err(e) => e,
                            };
                            let running = is_process_running("chat_bot.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("🤖 *Gestion de chat_bot*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("chat")
                                }))
                                .send()
                                .await;
                        }
                        "action_status_chat" => {
                            let running = is_process_running("chat_bot.exe");
                            let status_str = if running { "🟢 chat_bot est ACTIF" } else { "🔴 chat_bot est ARRÊTÉ" };
                            let text = format!("🤖 *Gestion de chat_bot*\n\nStatut : {}", status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("chat")
                                }))
                                .send()
                                .await;
                        }
                        "action_start_job" => {
                            let msg_res = start_process("job_agent.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => m,
                                Err(e) => e,
                            };
                            let running = is_process_running("job_agent.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("💼 *Gestion de job_agent*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("job")
                                }))
                                .send()
                                .await;
                        }
                        "action_stop_job" => {
                            let msg_res = stop_process("job_agent.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => m,
                                Err(e) => e,
                            };
                            let running = is_process_running("job_agent.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("💼 *Gestion de job_agent*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("job")
                                }))
                                .send()
                                .await;
                        }
                        "action_restart_job" => {
                            let _ = stop_process("job_agent.exe");
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            let msg_res = start_process("job_agent.exe");
                            let reply_txt = match msg_res {
                                Ok(m) => format!("🔄 Redémarré : {}", m),
                                Err(e) => e,
                            };
                            let running = is_process_running("job_agent.exe");
                            let status_str = if running { "🟢 En cours d'exécution" } else { "🔴 Arrêté" };
                            let text = format!("💼 *Gestion de job_agent*\n\n{}\n\nStatut actuel : {}", reply_txt, status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("job")
                                }))
                                .send()
                                .await;
                        }
                        "action_status_job" => {
                            let running = is_process_running("job_agent.exe");
                            let status_str = if running { "🟢 job_agent est ACTIF" } else { "🔴 job_agent est ARRÊTÉ" };
                            let text = format!("💼 *Gestion de job_agent*\n\nStatut : {}", status_str);
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": text,
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_bot_menu("job")
                                }))
                                .send()
                                .await;
                        }
                        "confirm_shutdown" => {
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": "⚠️ Es-tu sûr de vouloir éteindre complètement le Watchdog ?",
                                    "parse_mode": "Markdown",
                                    "reply_markup": get_shutdown_confirm_menu()
                                }))
                                .send()
                                .await;
                        }
                        "do_shutdown" => {
                            let _ = client
                                .post(format!("{}/editMessageText", tg_url))
                                .json(&json!({
                                    "chat_id": chat_id,
                                    "message_id": message_id,
                                    "text": "🔴 Arrêt du Watchdog Bot en cours...",
                                    "parse_mode": "Markdown"
                                }))
                                .send()
                                .await;
                            println!("Arrêt demandé via Telegram. Extinction du watchdog_bot.");
                            std::process::exit(0);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}
