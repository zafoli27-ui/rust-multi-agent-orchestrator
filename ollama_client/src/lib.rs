//! # ollama_client
//!
//! Client natif Ollama (`/api/chat` + sonde `/api/tags`) partagé par `job_agent`, `chat_bot`
//! et `watchdog_bot` pour l'architecture hybride à deux nœuds :
//! - **Nœud primaire** (`OLLAMA_URL`, ex. tour AMD Radeon RX 7900 XT, `OLLAMA_NUM_PARALLEL=1`,
//!   `num_ctx = 16384`, modèle `qwen4-agent:stable`).
//! - **Nœud de repli local** (`OLLAMA_FALLBACK_URL`, défaut `http://127.0.0.1:11434`, modèle
//!   `huihui_ai/qwen3-abliterated:8b`) activé automatiquement si le primaire est éteint,
//!   injoignable ou occupé au-delà du délai d'attente du verrou.
//!
//! ## Garanties OpSec et fiabilité
//! - Aucun secret ni aucune adresse IP réseau n'est affiché dans les journaux d'erreur.
//! - Verrouillage inter-processus léger par fichier atomique (`create_new`) entre `job_agent`
//!   et `chat_bot` pour respecter `OLLAMA_NUM_PARALLEL=1` sans concurrence sur la tour.
//! - Timeouts explicites (sonde `/api/tags` : 3 s ; inférence `/api/chat` : `OLLAMA_TIMEOUT_SECS`,
//!   défaut 300 s) et tentatives bornées.

use reqwest::Client;
use serde_json::{Map, Value, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_PRIMARY_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_PRIMARY_MODEL: &str = "qwen4-agent:stable";
pub const DEFAULT_FALLBACK_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_FALLBACK_MODEL: &str = "huihui_ai/qwen3-abliterated:8b";
pub const DEFAULT_NUM_CTX: u32 = 16384;
pub const DEFAULT_FALLBACK_MAX_CTX: u32 = 8192;
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 3;
pub const DEFAULT_MAX_RETRIES: usize = 2;

/// Normalise une URL Ollama en URL de base (`http://host:11434`) en retirant tout suffixe
/// `/api/chat`, `/api/tags`, `/api/generate` ou `/` final.
pub fn normalize_base_url(raw: &str) -> String {
    let mut base = raw.trim().trim_end_matches('/').to_string();
    for suffix in [
        "/api/chat",
        "/api/tags",
        "/api/generate",
        "/v1/chat/completions",
    ] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.trim_end_matches('/').to_string();
            break;
        }
    }
    if base.is_empty() {
        DEFAULT_FALLBACK_URL.to_string()
    } else {
        base
    }
}

/// Niveau de raisonnement natif Ollama (`think`) pour `POST /api/chat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThinkLevel {
    Off,
    Low,
    Medium,
    High,
}

impl ThinkLevel {
    pub fn to_json_value(self) -> Value {
        match self {
            ThinkLevel::Off => Value::Bool(false),
            ThinkLevel::Low => Value::String("low".to_string()),
            ThinkLevel::Medium => Value::String("medium".to_string()),
            ThinkLevel::High => Value::String("high".to_string()),
        }
    }

    pub fn to_bool_fallback(self) -> Value {
        Value::Bool(!matches!(self, ThinkLevel::Off))
    }

    pub fn as_label(self) -> &'static str {
        match self {
            ThinkLevel::Off => "false",
            ThinkLevel::Low => "low",
            ThinkLevel::Medium => "medium",
            ThinkLevel::High => "high",
        }
    }
}

/// Configuration centralisée des deux nœuds Ollama (primaire RX 7900 XT + repli local ROG).
#[derive(Debug, Clone)]
pub struct OllamaConfig {
    pub primary_url: String,
    pub primary_model: String,
    pub fallback_url: String,
    pub fallback_model: String,
    pub num_ctx: u32,
    pub fallback_num_ctx: u32,
    pub timeout_secs: u64,
    pub probe_timeout_secs: u64,
    pub lock_path: PathBuf,
    pub lock_wait_secs: u64,
    pub max_retries: usize,
}

impl OllamaConfig {
    /// Charge la configuration depuis les variables d'environnement (`.env`).
    pub fn from_env() -> Self {
        let primary_raw = env::var("OLLAMA_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_PRIMARY_URL.to_string());
        let primary_url = normalize_base_url(&primary_raw);

        let primary_model = env::var("OLLAMA_MODEL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_PRIMARY_MODEL.to_string());

        let fallback_raw = env::var("OLLAMA_FALLBACK_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_FALLBACK_URL.to_string());
        let fallback_url = normalize_base_url(&fallback_raw);

        let fallback_model = env::var("OLLAMA_FALLBACK_MODEL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_FALLBACK_MODEL.to_string());

        let num_ctx = env::var("OLLAMA_NUM_CTX")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v >= 512)
            .unwrap_or(DEFAULT_NUM_CTX);

        let fallback_num_ctx = env::var("OLLAMA_FALLBACK_NUM_CTX")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v >= 512)
            .unwrap_or_else(|| num_ctx.min(DEFAULT_FALLBACK_MAX_CTX));

        let timeout_secs = env::var("OLLAMA_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);

        let lock_path = env::var("OLLAMA_LOCK_PATH")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| env::temp_dir().join("agents_ollama_primary.lock"));

        let lock_wait_secs = env::var("OLLAMA_LOCK_WAIT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or_else(|| timeout_secs.min(120));

        Self {
            primary_url,
            primary_model,
            fallback_url,
            fallback_model,
            num_ctx,
            fallback_num_ctx,
            timeout_secs,
            probe_timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
            lock_path,
            lock_wait_secs,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }

    pub fn has_distinct_fallback(&self) -> bool {
        self.primary_url != self.fallback_url || self.primary_model != self.fallback_model
    }
}

/// Paramètres d'une requête `POST /api/chat`.
#[derive(Debug, Clone)]
pub struct ChatRequestOptions {
    pub num_ctx: u32,
    pub temperature: f64,
    pub think: ThinkLevel,
    pub json_format: bool,
    pub top_p: Option<f64>,
    pub top_k: Option<u32>,
    pub repeat_penalty: Option<f64>,
}

impl ChatRequestOptions {
    /// Preset déterministe pour l'extraction structurée JSON (`offer_extraction`, scoring) :
    /// `temperature = 0.0`, `think = false`, `format = "json"`.
    pub fn structured_extraction(num_ctx: u32) -> Self {
        Self {
            num_ctx,
            temperature: 0.0,
            think: ThinkLevel::Off,
            json_format: true,
            top_p: Some(0.9),
            top_k: None,
            repeat_penalty: None,
        }
    }

    /// Preset de rédaction structurée (`cv_generation`, `cover_letter`) :
    /// `temperature = 0.2`, `think = "medium"`, `format = "json"`.
    pub fn structured_reasoning(num_ctx: u32, think: ThinkLevel) -> Self {
        Self {
            num_ctx,
            temperature: 0.2,
            think,
            json_format: true,
            top_p: Some(0.9),
            top_k: None,
            repeat_penalty: None,
        }
    }

    /// Preset conversationnel pour `chat_bot` (`think = "medium"` par défaut).
    pub fn conversational(num_ctx: u32, temperature: f64, think: ThinkLevel) -> Self {
        Self {
            num_ctx,
            temperature,
            think,
            json_format: false,
            top_p: Some(0.95),
            top_k: Some(20),
            repeat_penalty: Some(1.05),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    Primary,
    Fallback,
}

impl NodeRole {
    pub fn label(self) -> &'static str {
        match self {
            NodeRole::Primary => "primaire (RX 7900 XT)",
            NodeRole::Fallback => "repli local (ROG)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeHealth {
    Online,
    HttpStatus(u16),
    Offline,
}

impl NodeHealth {
    pub fn is_online(&self) -> bool {
        matches!(self, NodeHealth::Online)
    }
}

#[derive(Debug, Clone)]
pub struct ChatResponse {
    pub content: String,
    pub node_role: NodeRole,
    pub model: String,
    pub num_ctx: u32,
    pub used_fallback: bool,
}

/// Retourne une description sanitisée d'une erreur `reqwest` sans jamais exposer d'URL ni d'IP.
pub fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    if let Some(status) = err.status() {
        return format!("HTTP {}", status.as_u16());
    }
    if err.is_timeout() {
        return "timeout".to_string();
    }
    if err.is_connect() {
        return "connexion impossible".to_string();
    }
    if err.is_decode() {
        return "réponse JSON illisible".to_string();
    }
    "erreur HTTP/réseau".to_string()
}

/// Construit le payload JSON natif pour `POST /api/chat` (`stream: false`, `options.num_ctx`,
/// `options.temperature`, `think`, et `format: "json"` si demandé).
pub fn build_chat_payload(
    model: &str,
    messages: &[Value],
    opts: &ChatRequestOptions,
    boolean_think_mode: bool,
) -> Value {
    let mut options_map = Map::new();
    options_map.insert("num_ctx".to_string(), json!(opts.num_ctx));
    options_map.insert("temperature".to_string(), json!(opts.temperature));
    if let Some(top_p) = opts.top_p {
        options_map.insert("top_p".to_string(), json!(top_p));
    }
    if let Some(top_k) = opts.top_k {
        options_map.insert("top_k".to_string(), json!(top_k));
    }
    if let Some(rep) = opts.repeat_penalty {
        options_map.insert("repeat_penalty".to_string(), json!(rep));
    }

    let think_val = if boolean_think_mode {
        opts.think.to_bool_fallback()
    } else {
        opts.think.to_json_value()
    };

    let mut root = Map::new();
    root.insert("model".to_string(), Value::String(model.to_string()));
    root.insert("messages".to_string(), Value::Array(messages.to_vec()));
    root.insert("stream".to_string(), Value::Bool(false));
    root.insert("think".to_string(), think_val);
    if opts.json_format {
        root.insert("format".to_string(), Value::String("json".to_string()));
    }
    root.insert("options".to_string(), Value::Object(options_map));
    Value::Object(root)
}

/// Sonde rapide `GET <base_url>/api/tags` avec timeout explicite (3 s par défaut).
pub async fn probe_tags(base_url: &str, timeout: Duration) -> NodeHealth {
    let normalized = normalize_base_url(base_url);
    let url = format!("{}/api/tags", normalized);
    let Ok(client) = Client::builder().timeout(timeout).build() else {
        return NodeHealth::Offline;
    };
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => NodeHealth::Online,
        Ok(resp) => NodeHealth::HttpStatus(resp.status().as_u16()),
        Err(_) => NodeHealth::Offline,
    }
}

/// Verrou inter-processus léger par fichier atomique (`create_new`) garantissant qu'un seul
/// agent (`job_agent` ou `chat_bot`) interroge simultanément la tour (`OLLAMA_NUM_PARALLEL=1`).
#[derive(Debug)]
pub struct OllamaFileLock {
    path: PathBuf,
}

impl OllamaFileLock {
    pub async fn acquire(
        path: &Path,
        wait_timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let deadline = Instant::now() + wait_timeout;
        loop {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let _ = writeln!(file, "pid={}\nts={}", std::process::id(), now_secs);
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Récupération d'un verrou orphelin si le fichier dépasse `stale_after`
                    if let Ok(meta) = fs::metadata(path)
                        && let Ok(modified) = meta.modified()
                        && let Ok(age) = SystemTime::now().duration_since(modified)
                        && age >= stale_after
                    {
                        let _ = fs::remove_file(path);
                        continue;
                    }

                    if Instant::now() >= deadline {
                        return Err("verrou primaire occupé au-delà du délai d'attente".to_string());
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(e) => {
                    return Err(format!(
                        "erreur création verrou inter-processus ({})",
                        e.kind()
                    ));
                }
            }
        }
    }
}

impl Drop for OllamaFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Envoie `POST <base_url>/api/chat` avec tentatives bornées et gestion propre des erreurs.
async fn send_chat_once_with_retries(
    base_url: &str,
    model: &str,
    messages: &[Value],
    opts: &ChatRequestOptions,
    timeout: Duration,
    max_retries: usize,
) -> Result<String, String> {
    let chat_url = format!("{}/api/chat", normalize_base_url(base_url));
    let client = Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| sanitize_reqwest_error(&e))?;

    let attempts = max_retries.max(1);
    let mut boolean_think = false;
    let mut last_err = String::from("échec requête Ollama");

    for attempt in 1..=attempts {
        let payload = build_chat_payload(model, messages, opts, boolean_think);
        match client.post(&chat_url).json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => {
                let data: Value = resp.json().await.map_err(|e| sanitize_reqwest_error(&e))?;
                return data["message"]["content"]
                    .as_str()
                    .map(|s| s.to_string())
                    .ok_or_else(|| "réponse Ollama vide".to_string());
            }
            Ok(resp) => {
                let code = resp.status().as_u16();
                // Compatibilité si un modèle n'accepte que `think: true/false` au lieu d'une chaîne
                if code == 400 && !boolean_think && !matches!(opts.think, ThinkLevel::Off) {
                    boolean_think = true;
                    last_err = "HTTP 400 (repli think booléen)".to_string();
                    continue;
                }
                last_err = format!("HTTP {}", code);
                if (500..=599).contains(&code) && attempt < attempts {
                    tokio::time::sleep(Duration::from_millis(400 * attempt as u64)).await;
                    continue;
                }
                return Err(last_err);
            }
            Err(e) => {
                let reason = sanitize_reqwest_error(&e);
                last_err = reason;
                if e.is_timeout() {
                    return Err(last_err);
                }
                if attempt < attempts {
                    tokio::time::sleep(Duration::from_millis(400 * attempt as u64)).await;
                    continue;
                }
                return Err(last_err);
            }
        }
    }

    Err(last_err)
}

/// Exécute une requête `/api/chat` avec sonde rapide `/api/tags` (3 s), verrouillage
/// inter-processus sur le nœud primaire (`OLLAMA_NUM_PARALLEL=1`) et bascule automatique
/// vers le nœud de repli local (`OLLAMA_FALLBACK_URL`) si le primaire est hors ligne ou occupé.
pub async fn chat_with_fallback(
    cfg: &OllamaConfig,
    messages: &[Value],
    base_opts: &ChatRequestOptions,
) -> Result<ChatResponse, String> {
    let probe_timeout = Duration::from_secs(cfg.probe_timeout_secs.max(1));
    let req_timeout = Duration::from_secs(cfg.timeout_secs.max(1));

    // 1. Sonde rapide sur le nœud primaire (`/api/tags`, timeout 3 s)
    let primary_health = probe_tags(&cfg.primary_url, probe_timeout).await;
    if primary_health.is_online() {
        let mut primary_opts = base_opts.clone();
        primary_opts.num_ctx = cfg.num_ctx;

        let lock_wait = Duration::from_secs(cfg.lock_wait_secs.max(1));
        let stale_after = Duration::from_secs(cfg.timeout_secs.saturating_add(30));

        match OllamaFileLock::acquire(&cfg.lock_path, lock_wait, stale_after).await {
            Ok(_guard) => {
                match send_chat_once_with_retries(
                    &cfg.primary_url,
                    &cfg.primary_model,
                    messages,
                    &primary_opts,
                    req_timeout,
                    cfg.max_retries,
                )
                .await
                {
                    Ok(content) => {
                        println!(
                            "[ollama] Requête traitée par le nœud {} | modèle : {} | num_ctx : {} | think : {}",
                            NodeRole::Primary.label(),
                            cfg.primary_model,
                            primary_opts.num_ctx,
                            primary_opts.think.as_label()
                        );
                        return Ok(ChatResponse {
                            content,
                            node_role: NodeRole::Primary,
                            model: cfg.primary_model.clone(),
                            num_ctx: primary_opts.num_ctx,
                            used_fallback: false,
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "[ollama] Échec sur le nœud {} ({}) -> tentative de bascule sur repli local.",
                            NodeRole::Primary.label(),
                            err
                        );
                        if !cfg.has_distinct_fallback() {
                            return Err(format!("nœud primaire en erreur ({})", err));
                        }
                    }
                }
            }
            Err(lock_err) => {
                eprintln!(
                    "[ollama] Nœud {} occupé ({}) -> tentative de bascule sur repli local.",
                    NodeRole::Primary.label(),
                    lock_err
                );
                if !cfg.has_distinct_fallback() {
                    return Err(lock_err);
                }
            }
        }
    } else if cfg.has_distinct_fallback() {
        eprintln!(
            "[ollama] Sonde /api/tags primaire indisponible ({:?}) -> bascule automatique sur le nœud {}.",
            primary_health,
            NodeRole::Fallback.label()
        );
    } else {
        return Err("serveur Ollama injoignable (sonde /api/tags échouée)".to_string());
    }

    // 2. Bascule automatique vers le nœud de repli local (ROG)
    let fallback_health = probe_tags(&cfg.fallback_url, probe_timeout).await;
    if !fallback_health.is_online() {
        return Err(
            "nœud primaire et nœud de repli local Ollama tous deux injoignables".to_string(),
        );
    }

    let mut fallback_opts = base_opts.clone();
    fallback_opts.num_ctx = cfg.fallback_num_ctx;

    let content = send_chat_once_with_retries(
        &cfg.fallback_url,
        &cfg.fallback_model,
        messages,
        &fallback_opts,
        req_timeout,
        cfg.max_retries,
    )
    .await
    .map_err(|e| format!("nœud de repli local en erreur ({})", e))?;

    println!(
        "[ollama] Requête traitée par le nœud {} | modèle : {} | num_ctx : {} | think : {}",
        NodeRole::Fallback.label(),
        cfg.fallback_model,
        fallback_opts.num_ctx,
        fallback_opts.think.as_label()
    );

    Ok(ChatResponse {
        content,
        node_role: NodeRole::Fallback,
        model: cfg.fallback_model.clone(),
        num_ctx: fallback_opts.num_ctx,
        used_fallback: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn unique_lock_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge valide")
            .as_nanos();
        env::temp_dir().join(format!("ollama_client_test_{}_{}.lock", tag, nanos))
    }

    /// Démarre un faux serveur Ollama sur `127.0.0.1:0` qui répond 200 sur `/api/tags` et `/api/chat`.
    async fn spawn_mock_ollama(reply_text: &'static str, delay_ms: u64) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if delay_ms > 0 && req.starts_with("POST /api/chat") {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let body = if req.starts_with("GET /api/tags") {
                        r#"{"models":[{"name":"mock"}]}"#.to_string()
                    } else {
                        json!({
                            "message": { "role": "assistant", "content": reply_text },
                            "done": true
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        format!("http://{}", addr)
    }

    /// Réserve puis libère immédiatement un port loopback afin d'obtenir une cible garantie fermée.
    async fn unused_local_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind port libre");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{}", addr)
    }

    #[test]
    fn payload_builder_sets_native_chat_fields_num_ctx_temperature_and_think() {
        let msgs = vec![
            json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": "usr"}),
        ];

        // 1. Extraction JSON structurée (`offer_extraction`) : temp 0, think false, num_ctx 16384
        let ext_opts = ChatRequestOptions::structured_extraction(16384);
        let ext_payload = build_chat_payload("qwen4-agent:stable", &msgs, &ext_opts, false);
        assert_eq!(ext_payload["model"], "qwen4-agent:stable");
        assert_eq!(ext_payload["stream"], false);
        assert_eq!(ext_payload["format"], "json");
        assert_eq!(ext_payload["think"], false);
        assert_eq!(ext_payload["options"]["num_ctx"], 16384);
        assert_eq!(ext_payload["options"]["temperature"], 0.0);

        // 2. Rédaction/raisonnement (`cover_letter` / `cv_generation`) : think "medium"
        let med_opts = ChatRequestOptions::structured_reasoning(16384, ThinkLevel::Medium);
        let med_payload = build_chat_payload("qwen4-agent:stable", &msgs, &med_opts, false);
        assert_eq!(med_payload["think"], "medium");
        assert_eq!(med_payload["options"]["num_ctx"], 16384);
        assert_eq!(med_payload["format"], "json");

        // 3. Requête complexe `chat_bot` : think "high", pas de `format: "json"`
        let high_opts = ChatRequestOptions::conversational(16384, 0.6, ThinkLevel::High);
        let high_payload = build_chat_payload("qwen4-agent:stable", &msgs, &high_opts, false);
        assert_eq!(high_payload["think"], "high");
        assert!(high_payload.get("format").is_none());
        assert_eq!(high_payload["options"]["top_k"], 20);
    }

    #[test]
    fn normalize_base_url_handles_generic_lan_and_legacy_chat_suffixes() {
        assert_eq!(
            normalize_base_url("http://192.168.1.50:11434/api/chat"),
            "http://192.168.1.50:11434"
        );
        assert_eq!(
            normalize_base_url("http://192.168.1.50:11434/"),
            "http://192.168.1.50:11434"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:11434/api/tags"),
            "http://127.0.0.1:11434"
        );
    }

    #[tokio::test]
    async fn selects_primary_when_online_and_falls_back_when_primary_unreachable() {
        let primary_url = spawn_mock_ollama("from-primary", 0).await;
        let fallback_url = spawn_mock_ollama("from-fallback", 0).await;
        let messages = vec![json!({"role": "user", "content": "ping"})];
        let opts = ChatRequestOptions::structured_extraction(16384);

        // Cas A : primaire joignable -> doit utiliser le primaire (`qwen4-agent:stable`, 16384)
        let cfg_primary = OllamaConfig {
            primary_url: primary_url.clone(),
            primary_model: "qwen4-agent:stable".to_string(),
            fallback_url: fallback_url.clone(),
            fallback_model: "huihui_ai/qwen3-abliterated:8b".to_string(),
            num_ctx: 16384,
            fallback_num_ctx: 8192,
            timeout_secs: 10,
            probe_timeout_secs: 2,
            lock_path: unique_lock_path("primary"),
            lock_wait_secs: 2,
            max_retries: 1,
        };
        let res_primary = chat_with_fallback(&cfg_primary, &messages, &opts)
            .await
            .expect("primaire doit répondre");
        assert_eq!(res_primary.node_role, NodeRole::Primary);
        assert!(!res_primary.used_fallback);
        assert_eq!(res_primary.model, "qwen4-agent:stable");
        assert_eq!(res_primary.num_ctx, 16384);
        assert_eq!(res_primary.content, "from-primary");

        // Cas B : primaire injoignable -> bascule automatique sur fallback local
        let dead_primary = unused_local_url().await;
        let cfg_fallback = OllamaConfig {
            primary_url: dead_primary,
            lock_path: unique_lock_path("fallback"),
            ..cfg_primary
        };
        let res_fb = chat_with_fallback(&cfg_fallback, &messages, &opts)
            .await
            .expect("fallback doit prendre le relais");
        assert_eq!(res_fb.node_role, NodeRole::Fallback);
        assert!(res_fb.used_fallback);
        assert_eq!(res_fb.model, "huihui_ai/qwen3-abliterated:8b");
        assert_eq!(res_fb.num_ctx, 8192);
        assert_eq!(res_fb.content, "from-fallback");
    }

    #[tokio::test]
    async fn enforces_ollama_timeout_secs_on_slow_server() {
        // Serveur primaire lent (2500 ms sur /api/chat) face à timeout_secs = 1 s (sans fallback distinct)
        let slow_url = spawn_mock_ollama("too-late", 2500).await;
        let cfg = OllamaConfig {
            primary_url: slow_url.clone(),
            primary_model: "qwen4-agent:stable".to_string(),
            fallback_url: slow_url,
            fallback_model: "qwen4-agent:stable".to_string(),
            num_ctx: 16384,
            fallback_num_ctx: 8192,
            timeout_secs: 1,
            probe_timeout_secs: 2,
            lock_path: unique_lock_path("timeout"),
            lock_wait_secs: 2,
            max_retries: 1,
        };
        let messages = vec![json!({"role": "user", "content": "slow"})];
        let opts = ChatRequestOptions::structured_reasoning(16384, ThinkLevel::Medium);

        let err = chat_with_fallback(&cfg, &messages, &opts)
            .await
            .expect_err("le timeout de 1 s doit interrompre la requête");
        assert!(
            err.contains("timeout"),
            "erreur attendue de type timeout, reçu : {}",
            err
        );
    }

    #[tokio::test]
    async fn interprocess_lock_blocks_concurrent_caller_until_released() {
        let lock_path = unique_lock_path("lock_serial");
        let guard =
            OllamaFileLock::acquire(&lock_path, Duration::from_secs(1), Duration::from_secs(60))
                .await
                .expect("premier verrou acquis");

        // Un second appelant avec délai court doit échouer tant que le premier détient le verrou
        let err = OllamaFileLock::acquire(
            &lock_path,
            Duration::from_millis(300),
            Duration::from_secs(60),
        )
        .await
        .expect_err("second verrou doit bloquer puis expirer");
        assert!(err.contains("verrou primaire occupé"));

        // Libération -> réacquisition immédiate réussie
        drop(guard);
        let guard2 =
            OllamaFileLock::acquire(&lock_path, Duration::from_secs(1), Duration::from_secs(60))
                .await
                .expect("second verrou acquis après libération");
        drop(guard2);
        assert!(!lock_path.exists());
    }
}
