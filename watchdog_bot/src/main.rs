//! # watchdog_bot
//!
//! Superviseur Telegram interactif du workspace `C:\Agents` (Inline Keyboards,
//! mise à jour sur place via `editMessageText` + horodatage `HH:MM:SS`, boutons
//! `🔄 Actualiser` et `🏠 Menu principal` sur chaque sous-menu, aucune suppression
//! d'historique, confirmation explicite pour `/shutdown_watchdog`).
//! Fournit le suivi des performances système (CPU via `sysinfo`, RAM, disque, GPU via
//! `nvidia-smi`, statut HTTP d'Ollama sur le port `11434`) et le contrôle des processus
//! `chat_bot.exe` et `job_agent.exe` (Démarrer, Arrêter, Redémarrer, Statut + PID).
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

use chrono::Local;
use serde_json::{json, Value};
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;
use sysinfo::{Disks, System};

const CREATE_NO_WINDOW: u32 = 0x08000000;

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

/// Résout le répertoire racine du workspace à partir de l'exécutable (portable même sous `SYSTEM`).
fn resolve_workspace_dir() -> PathBuf {
    if let Ok(exe_path) = env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            // Ex. C:\Agents\target\release\watchdog_bot.exe -> C:\Agents
            if let Some(target_dir) = exe_dir.parent() {
                if let Some(root_dir) = target_dir.parent() {
                    if root_dir.join(".env").exists() || root_dir.join("Cargo.toml").exists() {
                        return root_dir.to_path_buf();
                    }
                }
            }
            if exe_dir.join(".env").exists() {
                return exe_dir.to_path_buf();
            }
        }
    }
    let default_root = PathBuf::from("C:/Agents");
    if default_root.exists() {
        return default_root;
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Charge `.env` depuis le dossier de l'exécutable, le workspace racine ou `C:\Agents\.env`.
fn load_env_reliably(workspace_dir: &Path) {
    let mut candidates = vec![workspace_dir.join(".env")];
    if let Ok(exe_path) = env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            candidates.push(exe_dir.join(".env"));
        }
    }
    candidates.push(PathBuf::from("C:/Agents/.env"));
    candidates.push(PathBuf::from("./.env"));
    candidates.push(PathBuf::from("../.env"));

    for path in candidates {
        if path.exists() {
            let _ = dotenvy::from_path(&path);
            if env::var("TELEGRAM_WATCH_TOKEN").is_ok() || env::var("TELEGRAM_BOT_TOKEN").is_ok() {
                break;
            }
        }
    }
}

/// Journalise un événement minimal (sans aucun secret) dans `watchdog_startup.log`.
fn log_boot_event(workspace_dir: &Path, message: &str) {
    let log_path = workspace_dir.join("watchdog_startup.log");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "[{}] {}", Local::now().format("%Y-%m-%d %H:%M:%S"), message);
    }
}

fn find_executable(workspace_dir: &Path, name: &str) -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(exe_path) = env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            candidates.push(exe_dir.join(name));
        }
    }
    candidates.push(workspace_dir.join("target").join("release").join(name));
    candidates.push(PathBuf::from(format!("./target/release/{}", name)));
    candidates.push(PathBuf::from(format!("../target/release/{}", name)));
    candidates.push(PathBuf::from(format!("C:/Agents/target/release/{}", name)));

    for path in candidates {
        if path.exists() {
            return path;
        }
    }
    PathBuf::from(name)
}

fn get_process_pids(exe_name: &str) -> Vec<u32> {
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut pids = Vec::new();
    for (pid, proc) in sys.processes() {
        if proc.name().eq_ignore_ascii_case(exe_name) {
            pids.push(pid.as_u32());
        }
    }
    pids.sort_unstable();
    pids
}

fn format_process_status(exe_name: &str) -> String {
    let pids = get_process_pids(exe_name);
    if pids.is_empty() {
        "🔴 Arrêté".to_string()
    } else {
        let pid_list = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!("🟢 En cours (PID: {})", pid_list)
    }
}

fn stop_process(exe_name: &str) -> Result<String, String> {
    let output = StdCommand::new("taskkill")
        .args(["/f", "/im", exe_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match output {
        Ok(res) => {
            if res.status.success() {
                Ok(format!("⏹️ Processus {} arrêté.", exe_name))
            } else {
                Ok(format!("ℹ️ {} n'était pas en cours d'exécution.", exe_name))
            }
        }
        Err(e) => Err(format!("❌ Erreur lors de l'arrêt de {} : {}", exe_name, e)),
    }
}

fn start_process(workspace_dir: &Path, exe_name: &str) -> Result<String, String> {
    let target = find_executable(workspace_dir, exe_name);

    let res = StdCommand::new(&target)
        .current_dir(workspace_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    match res {
        Ok(_) => Ok(format!("▶️ Démarrage demandé pour {} (CREATE_NO_WINDOW).", exe_name)),
        Err(e) => Err(format!("❌ Erreur au démarrage de {} : {}", exe_name, e)),
    }
}

async fn get_performance_stats() -> String {
    let mut sys = System::new_all();
    sys.refresh_all();
    tokio::time::sleep(Duration::from_millis(250)).await;
    sys.refresh_cpu_usage();

    let cpu_usage = sys.global_cpu_usage();
    let total_ram = sys.total_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_ram = sys.used_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    let ram_percent = if total_ram > 0.0 {
        (used_ram / total_ram) * 100.0
    } else {
        0.0
    };

    let disks = Disks::new_with_refreshed_list();
    let mut disk_info = "Disque : Non disponible".to_string();
    for disk in disks.list() {
        let mount = disk.mount_point().to_string_lossy();
        let total = disk.total_space() as f64 / (1024.0 * 1024.0 * 1024.0);
        let avail = disk.available_space() as f64 / (1024.0 * 1024.0 * 1024.0);
        let used = total - avail;
        if mount.starts_with('C') || mount == "/" {
            disk_info = format!(
                "Disque {} : {:.1} Go / {:.1} Go utilisés ({:.1} Go libres)",
                mount, used, total, avail
            );
            break;
        }
    }

    let gpu_info = match StdCommand::new("nvidia-smi")
        .args([
            "--query-gpu=utilization.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(output) if output.status.success() => {
            let out_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
            format!("GPU (NVIDIA) : {} (util %, VRAM MiB)", out_str)
        }
        _ => "GPU : Non détecté / Non NVIDIA".to_string(),
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let ollama_status = match client.get("http://localhost:11434/").send().await {
        Ok(res) if res.status().is_success() => "🟢 En ligne (Port 11434)",
        _ => "🔴 Hors ligne / Injoignable",
    };

    format!(
        "📊 Statistiques du Système (Watchdog)\n\n\
         🖥️ CPU : {:.1} %\n\
         🧠 RAM : {:.2} Go / {:.2} Go ({:.1}%)\n\
         💾 {}\n\
         🎮 {}\n\
         🤖 Ollama : {}\n\n\
         🕒 Mis à jour : {}",
        cpu_usage,
        used_ram,
        total_ram,
        ram_percent,
        disk_info,
        gpu_info,
        ollama_status,
        now_hms()
    )
}

fn build_main_menu_text() -> String {
    let chat_st = format_process_status("chat_bot.exe");
    let job_st = format_process_status("job_agent.exe");
    format!(
        "🛡️ Watchdog Bot — Panneau de Contrôle\n\n\
         🤖 chat_bot : {}\n\
         💼 job_agent : {}\n\n\
         Sélectionne une option ci-dessous :\n\
         🕒 Mis à jour : {}",
        chat_st,
        job_st,
        now_hms()
    )
}

fn build_bot_panel_text(icon: &str, label: &str, exe_name: &str, note: Option<&str>) -> String {
    let status = format_process_status(exe_name);
    let note_block = match note {
        Some(n) if !n.trim().is_empty() => format!("\n{}\n", n),
        _ => String::new(),
    };
    format!(
        "{} Gestion de {}\n{}\n\
         Statut réel : {}\n\
         🕒 Mis à jour : {}",
        icon,
        label,
        note_block,
        status,
        now_hms()
    )
}

fn run_github_push(workspace_dir: &Path) -> String {
    let script_path = workspace_dir.join("scripts").join("push_github.ps1");
    if !script_path.exists() {
        return format!("❌ Script introuvable : {}", script_path.display());
    }

    let output = StdCommand::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path.to_string_lossy(),
        ])
        .current_dir(workspace_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(res) => {
            let stdout = String::from_utf8_lossy(&res.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();
            let combined = if stderr.is_empty() {
                stdout
            } else if stdout.is_empty() {
                stderr
            } else {
                format!("{}\n{}", stdout, stderr)
            };
            // Conserve les lignes finales utiles pour tenir confortablement dans Telegram
            let tail: String = combined
                .lines()
                .rev()
                .take(18)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            let truncated: String = tail.chars().take(3200).collect();

            if res.status.success() {
                format!("☁️ Push GitHub réussi\n\n{}", truncated)
            } else {
                format!("❌ Push GitHub échoué / bloqué\n\n{}", truncated)
            }
        }
        Err(e) => format!("❌ Erreur lancement push_github.ps1 : {}", e),
    }
}

fn get_main_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "📊 Performances", "callback_data": "menu_perf"}],
            [{"text": "🤖 Gérer chat_bot", "callback_data": "menu_chat"}],
            [{"text": "💼 Gérer job_agent", "callback_data": "menu_job"}],
            [{"text": "☁️ Push GitHub", "callback_data": "action_push_github"}],
            [
                {"text": "🔄 Actualiser", "callback_data": "menu_main"},
                {"text": "🔴 Arrêter Watchdog", "callback_data": "confirm_shutdown"}
            ]
        ]
    })
}

fn get_github_result_menu() -> Value {
    json!({
        "inline_keyboard": [
            [
                {"text": "☁️ Relancer Push", "callback_data": "action_push_github"},
                {"text": "🏠 Menu principal", "callback_data": "menu_main"}
            ]
        ]
    })
}

fn get_perf_menu() -> Value {
    json!({
        "inline_keyboard": [
            [
                {"text": "🔄 Actualiser", "callback_data": "menu_perf"},
                {"text": "🏠 Menu principal", "callback_data": "menu_main"}
            ]
        ]
    })
}

fn get_bot_menu(bot_key: &str) -> Value {
    let start_cb = format!("action_start_{}", bot_key);
    let stop_cb = format!("action_stop_{}", bot_key);
    let restart_cb = format!("action_restart_{}", bot_key);
    let refresh_cb = format!("menu_{}", bot_key);

    json!({
        "inline_keyboard": [
            [
                {"text": "▶️ Démarrer", "callback_data": start_cb},
                {"text": "⏹️ Arrêter", "callback_data": stop_cb}
            ],
            [
                {"text": "🔄 Redémarrer", "callback_data": restart_cb},
                {"text": "🔄 Actualiser", "callback_data": refresh_cb}
            ],
            [
                {"text": "🏠 Menu principal", "callback_data": "menu_main"}
            ]
        ]
    })
}

fn get_shutdown_confirm_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "✅ Oui, éteindre le Watchdog", "callback_data": "do_shutdown"}],
            [{"text": "🏠 Menu principal", "callback_data": "menu_main"}]
        ]
    })
}

async fn send_message(client: &reqwest::Client, tg_url: &str, chat_id: &str, text: &str, markup: Value) {
    let _ = client
        .post(format!("{}/sendMessage", tg_url))
        .json(&json!({
            "chat_id": chat_id,
            "text": text,
            "reply_markup": markup
        }))
        .send()
        .await;
}

async fn edit_message(
    client: &reqwest::Client,
    tg_url: &str,
    chat_id: &str,
    message_id: i64,
    text: &str,
    markup: Option<Value>,
) {
    let mut payload = json!({
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text
    });
    if let Some(m) = markup {
        payload["reply_markup"] = m;
    }
    let _ = client
        .post(format!("{}/editMessageText", tg_url))
        .json(&payload)
        .send()
        .await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workspace_dir = resolve_workspace_dir();
    load_env_reliably(&workspace_dir);
    log_boot_event(
        &workspace_dir,
        &format!(
            "Démarrage watchdog_bot (workspace: {})",
            workspace_dir.display()
        ),
    );

    let token = env::var("TELEGRAM_WATCH_TOKEN")
        .or_else(|_| env::var("TELEGRAM_BOT_TOKEN"))
        .expect("TELEGRAM_WATCH_TOKEN ou TELEGRAM_BOT_TOKEN manquant dans .env");
    let allowed_chat_id = env::var("TELEGRAM_CHAT_ID").expect("TELEGRAM_CHAT_ID manquant dans .env");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()?;
    let tg_url = format!("https://api.telegram.org/bot{}", token);

    // Résilience au démarrage Windows (Wi-Fi / DNS encore en cours d'initialisation) :
    // attend que l'API Telegram réponde sans jamais quitter sur erreur réseau.
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        match client.get(format!("{}/getMe", tg_url)).send().await {
            Ok(resp) if resp.status().is_success() => {
                log_boot_event(
                    &workspace_dir,
                    &format!("Connecté à l'API Telegram (tentative {})", attempt),
                );
                break;
            }
            Ok(resp) => {
                let msg = format!(
                    "API Telegram non prête au démarrage (HTTP {}, tentative {}), nouvel essai dans 5s...",
                    resp.status(),
                    attempt
                );
                eprintln!("{}", msg);
                if attempt <= 3 || attempt % 6 == 0 {
                    log_boot_event(&workspace_dir, &msg);
                }
            }
            Err(_) => {
                let msg = format!(
                    "Réseau/Wi-Fi indisponible au démarrage (tentative {}), nouvel essai dans 5s...",
                    attempt
                );
                eprintln!("{}", msg);
                if attempt <= 3 || attempt % 6 == 0 {
                    log_boot_event(&workspace_dir, &msg);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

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
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            },
            Err(_) => {
                eprintln!("Erreur réseau Telegram (nouvel essai dans 5s)...");
                tokio::time::sleep(Duration::from_secs(5)).await;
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
                                let body = build_main_menu_text();
                                send_message(&client, &tg_url, &allowed_chat_id, &body, get_main_menu()).await;
                            }
                            "/perf" => {
                                let stats = get_performance_stats().await;
                                send_message(&client, &tg_url, &allowed_chat_id, &stats, get_perf_menu()).await;
                            }
                            "/shutdown_watchdog" => {
                                let text = format!(
                                    "⚠️ Es-tu sûr de vouloir éteindre complètement le Watchdog ?\n\n🕒 {}",
                                    now_hms()
                                );
                                send_message(
                                    &client,
                                    &tg_url,
                                    &allowed_chat_id,
                                    &text,
                                    get_shutdown_confirm_menu(),
                                )
                                .await;
                            }
                            _ => {
                                let body = format!(
                                    "Commande inconnue. Utilise /menu ou /start.\n\n{}",
                                    build_main_menu_text()
                                );
                                send_message(&client, &tg_url, &allowed_chat_id, &body, get_main_menu()).await;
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
                            let body = build_main_menu_text();
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_main_menu())).await;
                        }
                        "action_push_github" => {
                            edit_message(
                                &client,
                                &tg_url,
                                &chat_id,
                                message_id,
                                &format!(
                                    "☁️ Contrôle OpSec, cargo check et push GitHub en cours...\n\n🕒 {}",
                                    now_hms()
                                ),
                                Some(json!({
                                    "inline_keyboard": [[
                                        {"text": "🏠 Menu principal", "callback_data": "menu_main"}
                                    ]]
                                })),
                            )
                            .await;

                            let ws_clone = workspace_dir.clone();
                            let result_txt = tokio::task::spawn_blocking(move || run_github_push(&ws_clone))
                                .await
                                .unwrap_or_else(|e| format!("❌ Erreur tâche push : {}", e));
                            let body = format!("{}\n\n🕒 Mis à jour : {}", result_txt, now_hms());
                            edit_message(
                                &client,
                                &tg_url,
                                &chat_id,
                                message_id,
                                &body,
                                Some(get_github_result_menu()),
                            )
                            .await;
                        }
                        "menu_perf" => {
                            let stats = get_performance_stats().await;
                            edit_message(&client, &tg_url, &chat_id, message_id, &stats, Some(get_perf_menu())).await;
                        }
                        "menu_chat" | "action_status_chat" => {
                            let body = build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", None);
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("chat"))).await;
                        }
                        "menu_job" | "action_status_job" => {
                            let body = build_bot_panel_text("💼", "job_agent", "job_agent.exe", None);
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("job"))).await;
                        }
                        "action_start_chat" => {
                            let note = start_process(&workspace_dir, "chat_bot.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("chat"))).await;
                        }
                        "action_stop_chat" => {
                            let note = stop_process("chat_bot.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("chat"))).await;
                        }
                        "action_restart_chat" => {
                            let _ = stop_process("chat_bot.exe");
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let note = match start_process(&workspace_dir, "chat_bot.exe") {
                                Ok(m) => format!("🔄 Redémarrage effectué : {}", m),
                                Err(e) => e,
                            };
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("chat"))).await;
                        }
                        "action_start_job" => {
                            let note = start_process(&workspace_dir, "job_agent.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("💼", "job_agent", "job_agent.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("job"))).await;
                        }
                        "action_stop_job" => {
                            let note = stop_process("job_agent.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("💼", "job_agent", "job_agent.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("job"))).await;
                        }
                        "action_restart_job" => {
                            let _ = stop_process("job_agent.exe");
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let note = match start_process(&workspace_dir, "job_agent.exe") {
                                Ok(m) => format!("🔄 Redémarrage effectué : {}", m),
                                Err(e) => e,
                            };
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text("💼", "job_agent", "job_agent.exe", Some(&note));
                            edit_message(&client, &tg_url, &chat_id, message_id, &body, Some(get_bot_menu("job"))).await;
                        }
                        "confirm_shutdown" => {
                            let text = format!(
                                "⚠️ Es-tu sûr de vouloir éteindre complètement le Watchdog ?\n\n🕒 {}",
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                &chat_id,
                                message_id,
                                &text,
                                Some(get_shutdown_confirm_menu()),
                            )
                            .await;
                        }
                        "do_shutdown" => {
                            edit_message(
                                &client,
                                &tg_url,
                                &chat_id,
                                message_id,
                                &format!("🔴 Arrêt du Watchdog Bot en cours... ({})", now_hms()),
                                None,
                            )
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
