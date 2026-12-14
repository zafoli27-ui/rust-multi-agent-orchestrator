//! # watchdog_bot
//!
//! Superviseur Telegram interactif du workspace `C:\Agents` (Inline Keyboards,
//! mise à jour sur place via `editMessageText` + horodatage `HH:MM:SS`, boutons
//! `🔄 Actualiser` et `🏠 Menu principal` sur chaque sous-menu, aucune suppression
//! d'historique, confirmations explicites en deux temps avant les actions sensibles).
//! Fournit le suivi des performances système (CPU via `sysinfo`, RAM, disque, GPU via
//! `nvidia-smi` avec repli compteurs Windows, statut HTTP d'Ollama configuré via `OLLAMA_URL`)
//! et le contrôle des processus `chat_bot.exe`, `job_agent.exe` et `spontaneous_mail_agent.exe`
//! (Démarrer, Arrêter, Redémarrer, Statut + PID) ainsi que le push GitHub avec timeout explicite (60 s).
//!
//! ## Variables `.env` requises
//! - `TELEGRAM_WATCH_TOKEN` (repli sur `TELEGRAM_BOT_TOKEN`) : jeton du bot Telegram Watchdog.
//! - `TELEGRAM_CHAT_ID` : identifiant numérique (`i64`) du chat autorisé.
//! - `TELEGRAM_USER_ID` *(optionnel, recommandé)* : identifiant numérique (`i64`) de l'utilisateur autorisé (`from.id`).
//! - `OLLAMA_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud primaire Ollama (ex. tour RX 7900 XT).
//! - `OLLAMA_MODEL` *(optionnel, défaut `qwen4-agent:stable`)* : modèle primaire.
//! - `OLLAMA_FALLBACK_URL` *(optionnel, défaut `http://127.0.0.1:11434`)* : nœud de repli local (ROG).
//! - `OLLAMA_FALLBACK_MODEL` *(optionnel, défaut `huihui_ai/qwen3-abliterated:8b`)* : modèle de repli.
//!
//! ## Règles de sécurité
//! - Validation numérique stricte (`i64`) sur `chat.id` et `from.id` (messages et `callback_query`).
//! - Interdiction stricte de logger ou d'exposer les valeurs secrètes de `.env` (tokens, URLs Telegram).
//! - Lancement détaché des processus enfants Windows avec `CREATE_NO_WINDOW` (`0x08000000`).
//! - Confirmations en deux temps avant arrêt/redémarrage d'un agent, push GitHub ou extinction du Watchdog.

use chrono::Local;
use ollama_client::{NodeHealth, OllamaConfig};
use serde_json::{Value, json};
use std::env;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;
use sysinfo::{Disks, System};
use tokio::process::Command as TokioCommand;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const GITHUB_PUSH_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
struct GpuMetrics {
    util_pct: u32,
    vram_used_mib: u32,
    vram_total_mib: u32,
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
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

/// Validation numérique stricte (`i64`) d'un message Telegram entrant (`chat.id` + `from.id` si configuré).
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

/// Parse proprement la sortie CSV de `nvidia-smi --query-gpu=utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits`.
fn parse_nvidia_smi_csv(raw: &str) -> Option<GpuMetrics> {
    let first_line = raw.lines().find(|l| !l.trim().is_empty())?;
    let parts: Vec<&str> = first_line.split(',').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let util_pct = parts[0].parse::<u32>().ok()?;
    let vram_used_mib = parts[1].parse::<u32>().ok()?;
    let vram_total_mib = parts[2].parse::<u32>().ok()?;
    Some(GpuMetrics {
        util_pct,
        vram_used_mib,
        vram_total_mib,
    })
}

/// Formate l'état d'un nœud Ollama (`/api/tags`) sans exposer d'adresse IP privée.
fn format_ollama_node_status(health: &NodeHealth, model: &str) -> String {
    match health {
        NodeHealth::Online => format!("🟢 En ligne ({})", model),
        NodeHealth::HttpStatus(code) => format!("🟡 Réponse HTTP {} ({})", code, model),
        NodeHealth::Offline => format!("🔴 Hors ligne ({})", model),
    }
}

/// Résout le répertoire racine du workspace à partir de l'exécutable (portable même sous compte de service).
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

/// Charge `.env` depuis le dossier de l'exécutable, le workspace racine ou `C:\Agents\.env`.
fn load_env_reliably(workspace_dir: &Path) {
    let mut candidates = vec![workspace_dir.join(".env")];
    if let Ok(exe_path) = env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        candidates.push(exe_dir.join(".env"));
    }
    candidates.push(PathBuf::from("C:/Agents/.env"));
    candidates.push(PathBuf::from("./.env"));
    candidates.push(PathBuf::from("../.env"));

    for path in candidates {
        if path.exists() {
            let _ = dotenvy::from_path_override(&path);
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
        let _ = writeln!(
            file,
            "[{}] {}",
            Local::now().format("%Y-%m-%d %H:%M:%S"),
            message
        );
    }
}

fn find_executable(workspace_dir: &Path, name: &str) -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(exe_path) = env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        candidates.push(exe_dir.join(name));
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
    load_env_reliably(workspace_dir);
    let target = find_executable(workspace_dir, exe_name);

    let res = StdCommand::new(&target)
        .current_dir(workspace_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    match res {
        Ok(_) => Ok(format!(
            "▶️ Démarrage demandé pour {} (CREATE_NO_WINDOW).",
            exe_name
        )),
        Err(e) => Err(format!("❌ Erreur au démarrage de {} : {}", exe_name, e)),
    }
}

/// Repli GPU Windows via compteurs de performance uniquement si `nvidia-smi` est absent.
fn probe_windows_gpu_counter() -> Option<f64> {
    let output = StdCommand::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-Counter '\\GPU Engine(*engtype_3D)\\Utilization Percentage' -ErrorAction SilentlyContinue).CounterSamples | Measure-Object -Property CookedValue -Sum | Select-Object -ExpandProperty Sum",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout)
        .trim()
        .replace(',', ".");
    raw.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

/// Lit les métriques GPU réelles : `nvidia-smi` en priorité sur le ROG, repli compteurs Windows si
/// `nvidia-smi` est absent, sinon `GPU : indisponible` (aucune valeur simulée).
fn probe_gpu_status() -> String {
    let nv_res = StdCommand::new("nvidia-smi")
        .args([
            "--query-gpu=utilization.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match nv_res {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(m) = parse_nvidia_smi_csv(&stdout) {
                format!(
                    "GPU (NVIDIA) : {} % | VRAM : {} / {} MiB",
                    m.util_pct, m.vram_used_mib, m.vram_total_mib
                )
            } else {
                eprintln!("[gpu] Sortie nvidia-smi non parsable.");
                "GPU : indisponible".to_string()
            }
        }
        Ok(output) => {
            eprintln!(
                "[gpu] nvidia-smi a retourné un code d'erreur ({:?}).",
                output.status.code()
            );
            "GPU : indisponible".to_string()
        }
        Err(e) if e.kind() == ErrorKind::NotFound => match probe_windows_gpu_counter() {
            Some(pct) => format!("GPU (Windows 3D) : {:.1} %", pct.min(100.0)),
            None => "GPU : indisponible".to_string(),
        },
        Err(e) => {
            eprintln!("[gpu] Erreur exécution nvidia-smi ({}).", e.kind());
            "GPU : indisponible".to_string()
        }
    }
}

async fn get_performance_stats(workspace_dir: &Path) -> String {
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
    let mut disk_info = "Disque : indisponible".to_string();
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

    let gpu_info = tokio::task::spawn_blocking(probe_gpu_status)
        .await
        .unwrap_or_else(|_| "GPU : indisponible".to_string());

    load_env_reliably(workspace_dir);
    let ollama_cfg = OllamaConfig::from_env();
    let probe_timeout = Duration::from_secs(ollama_cfg.probe_timeout_secs);
    let (primary_health, fallback_health) = tokio::join!(
        ollama_client::probe_tags(&ollama_cfg.primary_url, probe_timeout),
        ollama_client::probe_tags(&ollama_cfg.fallback_url, probe_timeout),
    );
    let primary_status = format_ollama_node_status(&primary_health, &ollama_cfg.primary_model);
    let fallback_status = format_ollama_node_status(&fallback_health, &ollama_cfg.fallback_model);

    let chat_st = format_process_status("chat_bot.exe");
    let job_st = format_process_status("job_agent.exe");
    let mail_st = format_process_status("spontaneous_mail_agent.exe");

    format!(
        "📊 Statistiques du Système (Watchdog)\n\n\
         🖥️ CPU : {:.1} %\n\
         🧠 RAM : {:.2} Go / {:.2} Go ({:.1}%)\n\
         💾 {}\n\
         🎮 {}\n\
         🤖 Ollama primaire (Tour RX 7900 XT) : {}\n\
         💻 Ollama repli local (ROG) : {}\n\n\
         🤖 chat_bot : {}\n\
         💼 job_agent : {}\n\
         ✉️ spontaneous_mail_agent : {}\n\n\
         🕒 Mis à jour : {}",
        cpu_usage,
        used_ram,
        total_ram,
        ram_percent,
        disk_info,
        gpu_info,
        primary_status,
        fallback_status,
        chat_st,
        job_st,
        mail_st,
        now_hms()
    )
}

fn build_main_menu_text() -> String {
    let chat_st = format_process_status("chat_bot.exe");
    let job_st = format_process_status("job_agent.exe");
    let mail_st = format_process_status("spontaneous_mail_agent.exe");
    format!(
        "🛡️ Watchdog Bot — Panneau de Contrôle\n\n\
         🤖 chat_bot : {}\n\
         💼 job_agent : {}\n\
         ✉️ spontaneous_mail_agent : {}\n\n\
         Sélectionne une option ci-dessous :\n\
         🕒 Mis à jour : {}",
        chat_st,
        job_st,
        mail_st,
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

/// Exécute `scripts/push_github.ps1` avec `CREATE_NO_WINDOW` et un timeout explicite de 60 s.
async fn run_github_push(workspace_dir: &Path) -> String {
    let script_path = workspace_dir.join("scripts").join("push_github.ps1");
    if !script_path.exists() {
        return format!("❌ Script introuvable : {}", script_path.display());
    }

    let mut cmd = TokioCommand::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        &script_path.to_string_lossy(),
    ])
    .current_dir(workspace_dir)
    .creation_flags(CREATE_NO_WINDOW)
    .kill_on_drop(true);

    match tokio::time::timeout(Duration::from_secs(GITHUB_PUSH_TIMEOUT_SECS), cmd.output()).await {
        Ok(Ok(res)) => {
            let stdout = String::from_utf8_lossy(&res.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&res.stderr).trim().to_string();
            let combined = if stderr.is_empty() {
                stdout
            } else if stdout.is_empty() {
                stderr
            } else {
                format!("{}\n{}", stdout, stderr)
            };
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
        Ok(Err(e)) => format!("❌ Erreur lancement push_github.ps1 ({}).", e.kind()),
        Err(_) => format!(
            "⏱️ Timeout dépassé ({} s) : exécution de push_github.ps1 interrompue.",
            GITHUB_PUSH_TIMEOUT_SECS
        ),
    }
}

fn get_main_menu() -> Value {
    json!({
        "inline_keyboard": [
            [{"text": "📊 Performances", "callback_data": "menu_perf"}],
            [{"text": "🤖 Gérer chat_bot", "callback_data": "menu_chat"}],
            [{"text": "💼 Gérer job_agent", "callback_data": "menu_job"}],
            [{"text": "✉️ Gérer spontaneous_mail_agent", "callback_data": "menu_mail"}],
            [{"text": "☁️ Push GitHub", "callback_data": "confirm_push_github"}],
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
                {"text": "☁️ Relancer Push", "callback_data": "confirm_push_github"},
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
    let stop_cb = format!("confirm_stop_{}", bot_key);
    let restart_cb = format!("confirm_restart_{}", bot_key);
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

fn get_confirm_menu(confirm_label: &str, confirm_cb: &str, cancel_cb: &str) -> Value {
    json!({
        "inline_keyboard": [
            [{"text": confirm_label, "callback_data": confirm_cb}],
            [
                {"text": "⬅️ Annuler", "callback_data": cancel_cb},
                {"text": "🏠 Menu principal", "callback_data": "menu_main"}
            ]
        ]
    })
}

async fn send_message(
    client: &reqwest::Client,
    tg_url: &str,
    chat_id: i64,
    text: &str,
    markup: Value,
) {
    match client
        .post(format!("{}/sendMessage", tg_url))
        .json(&json!({
            "chat_id": chat_id,
            "text": text,
            "reply_markup": markup
        }))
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

async fn edit_message(
    client: &reqwest::Client,
    tg_url: &str,
    chat_id: i64,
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
                    resp.status().as_u16(),
                    attempt
                );
                eprintln!("{}", msg);
                if attempt <= 3 || attempt.is_multiple_of(6) {
                    log_boot_event(&workspace_dir, &msg);
                }
            }
            Err(e) => {
                let msg = format!(
                    "Réseau/Wi-Fi indisponible au démarrage ({}, tentative {}), nouvel essai dans 5s...",
                    sanitize_reqwest_error(&e),
                    attempt
                );
                eprintln!("{}", msg);
                if attempt <= 3 || attempt.is_multiple_of(6) {
                    log_boot_event(&workspace_dir, &msg);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    println!(
        "watchdog_bot actif sur Telegram (filtre user_id : {}).",
        allowed_user_id.is_some()
    );

    let mut offset: i64 = 0;
    loop {
        let res = client
            .get(format!("{}/getUpdates", tg_url))
            .query(&[("timeout", "30"), ("offset", &offset.to_string())])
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
                    "[telegram] Erreur HTTP getUpdates (HTTP {}), pause 5s.",
                    r.status().as_u16()
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            Err(e) => {
                eprintln!(
                    "[telegram] Erreur réseau getUpdates ({}), pause 5s.",
                    sanitize_reqwest_error(&e)
                );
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
                    if !is_authorized_message(msg, allowed_chat_id, allowed_user_id) {
                        eprintln!(
                            "[auth] Message refusé (chat_id={:?}, user_id={:?})",
                            msg["chat"]["id"].as_i64(),
                            msg["from"]["id"].as_i64()
                        );
                        continue;
                    }
                    if let Some(text) = msg["text"].as_str().map(str::trim) {
                        match text {
                            "/start" | "/menu" | "/status" => {
                                let body = build_main_menu_text();
                                send_message(
                                    &client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &body,
                                    get_main_menu(),
                                )
                                .await;
                            }
                            "/perf" => {
                                let stats = get_performance_stats(&workspace_dir).await;
                                send_message(
                                    &client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &stats,
                                    get_perf_menu(),
                                )
                                .await;
                            }
                            "/shutdown_watchdog" => {
                                let text = format!(
                                    "⚠️ Confirmation requise : éteindre complètement le Watchdog ?\n\n🕒 {}",
                                    now_hms()
                                );
                                send_message(
                                    &client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &text,
                                    get_confirm_menu(
                                        "✅ Oui, éteindre le Watchdog",
                                        "do_shutdown",
                                        "menu_main",
                                    ),
                                )
                                .await;
                            }
                            _ => {
                                let body = format!(
                                    "Commande inconnue. Utilise /menu ou /start.\n\n{}",
                                    build_main_menu_text()
                                );
                                send_message(
                                    &client,
                                    &tg_url,
                                    allowed_chat_id,
                                    &body,
                                    get_main_menu(),
                                )
                                .await;
                            }
                        }
                    }
                }

                if let Some(cb) = update.get("callback_query") {
                    if !is_authorized_callback(cb, allowed_chat_id, allowed_user_id) {
                        eprintln!(
                            "[auth] Callback refusé (chat_id={:?}, user_id={:?})",
                            cb["message"]["chat"]["id"].as_i64(),
                            cb["from"]["id"].as_i64()
                        );
                        continue;
                    }

                    let data = cb["data"].as_str().unwrap_or("");
                    let cb_id = cb["id"].as_str().unwrap_or("");
                    let message_id = cb["message"]["message_id"].as_i64().unwrap_or(0);

                    if let Err(e) = client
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

                    match data {
                        "menu_main" => {
                            let body = build_main_menu_text();
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_main_menu()),
                            )
                            .await;
                        }
                        "confirm_push_github" => {
                            let body = format!(
                                "⚠️ Confirmation requise : exécuter le contrôle OpSec, cargo check et le push vers GitHub ?\n\n🕒 {}",
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer Push GitHub",
                                    "action_push_github",
                                    "menu_main",
                                )),
                            )
                            .await;
                        }
                        "action_push_github" => {
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &format!(
                                    "☁️ Contrôle OpSec, cargo check et push GitHub en cours (timeout {} s)...\n\n🕒 {}",
                                    GITHUB_PUSH_TIMEOUT_SECS,
                                    now_hms()
                                ),
                                Some(json!({
                                    "inline_keyboard": [[
                                        {"text": "🏠 Menu principal", "callback_data": "menu_main"}
                                    ]]
                                })),
                            )
                            .await;

                            let result_txt = run_github_push(&workspace_dir).await;
                            let body = format!("{}\n\n🕒 Mis à jour : {}", result_txt, now_hms());
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_github_result_menu()),
                            )
                            .await;
                        }
                        "menu_perf" => {
                            let stats = get_performance_stats(&workspace_dir).await;
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &stats,
                                Some(get_perf_menu()),
                            )
                            .await;
                        }
                        "menu_chat" | "action_status_chat" => {
                            let body = build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", None);
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("chat")),
                            )
                            .await;
                        }
                        "menu_job" | "action_status_job" => {
                            let body =
                                build_bot_panel_text("💼", "job_agent", "job_agent.exe", None);
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("job")),
                            )
                            .await;
                        }
                        "menu_mail" | "action_status_mail" => {
                            let body = build_bot_panel_text(
                                "✉️",
                                "spontaneous_mail_agent",
                                "spontaneous_mail_agent.exe",
                                None,
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("mail")),
                            )
                            .await;
                        }
                        "confirm_stop_chat" => {
                            let body = format!(
                                "⚠️ Confirmation requise : arrêter chat_bot.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("chat_bot.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer l'arrêt de chat_bot",
                                    "action_stop_chat",
                                    "menu_chat",
                                )),
                            )
                            .await;
                        }
                        "confirm_restart_chat" => {
                            let body = format!(
                                "⚠️ Confirmation requise : redémarrer chat_bot.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("chat_bot.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer le redémarrage de chat_bot",
                                    "action_restart_chat",
                                    "menu_chat",
                                )),
                            )
                            .await;
                        }
                        "confirm_stop_job" => {
                            let body = format!(
                                "⚠️ Confirmation requise : arrêter job_agent.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("job_agent.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer l'arrêt de job_agent",
                                    "action_stop_job",
                                    "menu_job",
                                )),
                            )
                            .await;
                        }
                        "confirm_restart_job" => {
                            let body = format!(
                                "⚠️ Confirmation requise : redémarrer job_agent.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("job_agent.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer le redémarrage de job_agent",
                                    "action_restart_job",
                                    "menu_job",
                                )),
                            )
                            .await;
                        }
                        "confirm_stop_mail" => {
                            let body = format!(
                                "⚠️ Confirmation requise : arrêter spontaneous_mail_agent.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("spontaneous_mail_agent.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer l'arrêt de spontaneous_mail_agent",
                                    "action_stop_mail",
                                    "menu_mail",
                                )),
                            )
                            .await;
                        }
                        "confirm_restart_mail" => {
                            let body = format!(
                                "⚠️ Confirmation requise : redémarrer spontaneous_mail_agent.exe ?\n\nStatut réel : {}\n🕒 {}",
                                format_process_status("spontaneous_mail_agent.exe"),
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_confirm_menu(
                                    "✅ Confirmer le redémarrage de spontaneous_mail_agent",
                                    "action_restart_mail",
                                    "menu_mail",
                                )),
                            )
                            .await;
                        }
                        "action_start_chat" => {
                            let note =
                                start_process(&workspace_dir, "chat_bot.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body =
                                build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("chat")),
                            )
                            .await;
                        }
                        "action_stop_chat" => {
                            let note = stop_process("chat_bot.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body =
                                build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("chat")),
                            )
                            .await;
                        }
                        "action_restart_chat" => {
                            let _ = stop_process("chat_bot.exe");
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let note = match start_process(&workspace_dir, "chat_bot.exe") {
                                Ok(m) => format!("🔄 Redémarrage effectué : {}", m),
                                Err(e) => e,
                            };
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body =
                                build_bot_panel_text("🤖", "chat_bot", "chat_bot.exe", Some(&note));
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("chat")),
                            )
                            .await;
                        }
                        "action_start_job" => {
                            let note = start_process(&workspace_dir, "job_agent.exe")
                                .unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "💼",
                                "job_agent",
                                "job_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("job")),
                            )
                            .await;
                        }
                        "action_stop_job" => {
                            let note = stop_process("job_agent.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "💼",
                                "job_agent",
                                "job_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("job")),
                            )
                            .await;
                        }
                        "action_restart_job" => {
                            let _ = stop_process("job_agent.exe");
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let note = match start_process(&workspace_dir, "job_agent.exe") {
                                Ok(m) => format!("🔄 Redémarrage effectué : {}", m),
                                Err(e) => e,
                            };
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "💼",
                                "job_agent",
                                "job_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("job")),
                            )
                            .await;
                        }
                        "action_start_mail" => {
                            let note = start_process(&workspace_dir, "spontaneous_mail_agent.exe")
                                .unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "✉️",
                                "spontaneous_mail_agent",
                                "spontaneous_mail_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("mail")),
                            )
                            .await;
                        }
                        "action_stop_mail" => {
                            let note =
                                stop_process("spontaneous_mail_agent.exe").unwrap_or_else(|e| e);
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "✉️",
                                "spontaneous_mail_agent",
                                "spontaneous_mail_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("mail")),
                            )
                            .await;
                        }
                        "action_restart_mail" => {
                            let _ = stop_process("spontaneous_mail_agent.exe");
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let note =
                                match start_process(&workspace_dir, "spontaneous_mail_agent.exe") {
                                    Ok(m) => format!("🔄 Redémarrage effectué : {}", m),
                                    Err(e) => e,
                                };
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            let body = build_bot_panel_text(
                                "✉️",
                                "spontaneous_mail_agent",
                                "spontaneous_mail_agent.exe",
                                Some(&note),
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &body,
                                Some(get_bot_menu("mail")),
                            )
                            .await;
                        }
                        "confirm_shutdown" => {
                            let text = format!(
                                "⚠️ Confirmation requise : éteindre complètement le Watchdog ?\n\n🕒 {}",
                                now_hms()
                            );
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
                                message_id,
                                &text,
                                Some(get_confirm_menu(
                                    "✅ Oui, éteindre le Watchdog",
                                    "do_shutdown",
                                    "menu_main",
                                )),
                            )
                            .await;
                        }
                        "do_shutdown" => {
                            edit_message(
                                &client,
                                &tg_url,
                                allowed_chat_id,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_message_and_callback_require_matching_i64_ids() {
        let msg = json!({
            "chat": { "id": 1001_i64 },
            "from": { "id": 2002_i64 }
        });
        assert!(is_authorized_message(&msg, 1001, None));
        assert!(is_authorized_message(&msg, 1001, Some(2002)));
        assert!(!is_authorized_message(&msg, 1001, Some(9999)));
        assert!(!is_authorized_message(&msg, 8888, Some(2002)));

        let cb = json!({
            "id": "cb1",
            "from": { "id": 2002_i64 },
            "message": { "message_id": 42_i64, "chat": { "id": 1001_i64 } }
        });
        assert!(is_authorized_callback(&cb, 1001, None));
        assert!(is_authorized_callback(&cb, 1001, Some(2002)));
        assert!(!is_authorized_callback(&cb, 1001, Some(3003)));
        assert!(!is_authorized_callback(&cb, 7777, Some(2002)));
    }

    #[test]
    fn nvidia_smi_csv_parsing_and_fallback() {
        let parsed = parse_nvidia_smi_csv("24, 3450, 8192\n").expect("CSV valide");
        assert_eq!(
            parsed,
            GpuMetrics {
                util_pct: 24,
                vram_used_mib: 3450,
                vram_total_mib: 8192
            }
        );

        assert_eq!(parse_nvidia_smi_csv(""), None);
        assert_eq!(parse_nvidia_smi_csv("NVIDIA-SMI has failed"), None);
        assert_eq!(parse_nvidia_smi_csv("N/A, N/A, 8192"), None);
    }

    #[test]
    fn ollama_dual_node_status_formatting_distinguishes_primary_and_fallback() {
        assert_eq!(
            format_ollama_node_status(&NodeHealth::Online, "qwen4-agent:stable"),
            "🟢 En ligne (qwen4-agent:stable)"
        );
        assert_eq!(
            format_ollama_node_status(&NodeHealth::Offline, "huihui_ai/qwen3-abliterated:8b"),
            "🔴 Hors ligne (huihui_ai/qwen3-abliterated:8b)"
        );
        assert_eq!(
            format_ollama_node_status(&NodeHealth::HttpStatus(503), "qwen4-agent:stable"),
            "🟡 Réponse HTTP 503 (qwen4-agent:stable)"
        );
    }
}
