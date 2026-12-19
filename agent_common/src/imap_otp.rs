//! Extracteur IMAP en lecture seule (`rustls` uniquement — zéro OpenSSL) pour récupérer
//! uniquement un code de vérification ATS (OTP de 4 à 8 chiffres) reçu sur `GMAIL_USER`,
//! sans jamais exposer la session ni les identifiants Gmail au navigateur distant.

use crate::env::{read_workspace_env_var, reload_workspace_env};
use futures_util::TryStreamExt;
use mail_parser::MessageParser;
use regex::Regex;
use rustls_pki_types::ServerName;
use std::env;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_SNIPPET_CHARS: usize = 1600;

/// Installe le fournisseur CryptoProvider `aws-lc-rs` pour `rustls 0.23` (idempotent).
pub fn install_rustls_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[derive(Debug, Clone)]
pub struct ImapOtpConfig {
    pub gmail_user: String,
    pub gmail_app_password: String,
    pub imap_host: String,
    pub imap_port: u16,
}

impl ImapOtpConfig {
    /// Recharge `.env` depuis le workspace et lit les paramètres IMAP Gmail en lecture seule.
    pub fn from_workspace(workspace_dir: &Path) -> Result<Self, String> {
        let _ = reload_workspace_env(workspace_dir);
        let gmail_user = read_workspace_env_var(workspace_dir, "GMAIL_USER")
            .ok_or_else(|| "GMAIL_USER manquant dans .env".to_string())?;
        let raw_pass = read_workspace_env_var(workspace_dir, "GMAIL_APP_PASSWORD")
            .ok_or_else(|| "GMAIL_APP_PASSWORD manquant dans .env".to_string())?;
        let gmail_app_password: String = raw_pass.chars().filter(|c| !c.is_whitespace()).collect();
        if gmail_app_password.is_empty() {
            return Err("GMAIL_APP_PASSWORD vide dans .env".to_string());
        }
        let imap_host = read_workspace_env_var(workspace_dir, "IMAP_HOST")
            .unwrap_or_else(|| "imap.gmail.com".to_string());
        let imap_port = read_workspace_env_var(workspace_dir, "IMAP_PORT")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(993);

        Ok(Self {
            gmail_user,
            gmail_app_password,
            imap_host,
            imap_port,
        })
    }

    /// Lit les paramètres IMAP Gmail depuis les variables d'environnement courantes.
    pub fn from_env() -> Result<Self, String> {
        let gmail_user = env::var("GMAIL_USER")
            .map_err(|_| "GMAIL_USER manquant dans .env".to_string())?
            .trim()
            .to_string();
        if gmail_user.is_empty() {
            return Err("GMAIL_USER vide dans .env".to_string());
        }
        let raw_pass = env::var("GMAIL_APP_PASSWORD")
            .map_err(|_| "GMAIL_APP_PASSWORD manquant dans .env".to_string())?;
        let gmail_app_password: String = raw_pass.chars().filter(|c| !c.is_whitespace()).collect();
        if gmail_app_password.is_empty() {
            return Err("GMAIL_APP_PASSWORD vide dans .env".to_string());
        }
        let imap_host = env::var("IMAP_HOST")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "imap.gmail.com".to_string());
        let imap_port = env::var("IMAP_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(993);

        Ok(Self {
            gmail_user,
            gmail_app_password,
            imap_host,
            imap_port,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpCodeMatch {
    pub code: String,
    pub from_addr: String,
    pub subject: String,
    pub timestamp: i64,
}

fn normalize_domain_hint(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .trim_matches('.')
        .to_lowercase()
}

fn strip_html_for_otp(raw_html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_TAGS: OnceLock<Regex> = OnceLock::new();

    let re_script = RE_SCRIPT
        .get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").expect("regex script"));
    let re_style = RE_STYLE
        .get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").expect("regex style"));
    let re_tags = RE_TAGS.get_or_init(|| Regex::new(r"(?s)<[^>]+>").expect("regex tags"));

    let s1 = re_script.replace_all(raw_html, " ");
    let s2 = re_style.replace_all(&s1, " ");
    let s3 = re_tags.replace_all(&s2, " ");
    let s4 = s3
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"");
    let collapsed = s4.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(MAX_SNIPPET_CHARS).collect()
}

/// Vérifie si un courriel correspond à `domain_hint` (domaine complet, sous-domaine/marque
/// ou famille ATS identique), afin d'éviter d'extraire un code OTP sans rapport.
fn matches_domain_hint(from_l: &str, combined_l: &str, hint_raw: &str) -> bool {
    let hint = normalize_domain_hint(hint_raw);
    if hint.is_empty() {
        return true;
    }

    if from_l.contains(&hint) || combined_l.contains(&hint) {
        return true;
    }

    // Extrait les segments significatifs du hint (ex. `desjardins.wd3.myworkdayjobs.com` -> `desjardins`, `myworkdayjobs`)
    const GENERIC_LABELS: &[&str] = &[
        "com",
        "ca",
        "org",
        "net",
        "io",
        "co",
        "qc",
        "jobs",
        "careers",
        "carrieres",
        "apply",
        "boards",
        "www",
        "mail",
        "noreply",
        "wd1",
        "wd2",
        "wd3",
        "wd5",
        "myworkdayjobs",
        "myworkday",
        "workday",
    ];
    let labels: Vec<&str> = hint
        .split(['.', '-', '_', ' '])
        .map(str::trim)
        .filter(|s| s.len() >= 3)
        .collect();

    // Si le hint contient une marque spécifique (hors étiquettes génériques), vérifie si la marque
    // ou le domaine ATS exact du hint figure dans l'expéditeur ou le message.
    let specific_tokens: Vec<&str> = labels
        .iter()
        .copied()
        .filter(|tok| !GENERIC_LABELS.contains(tok))
        .collect();

    if specific_tokens
        .iter()
        .any(|tok| from_l.contains(tok) || combined_l.contains(tok))
    {
        return true;
    }

    // Si le hint pointe vers une plateforme ATS spécifique (ex. `myworkdayjobs.com`, `greenhouse.io`),
    // n'accepte que les courriels provenant de cette même famille ATS.
    const ATS_FAMILIES: &[(&str, &[&str])] = &[
        ("workday", &["workday", "myworkday"]),
        ("greenhouse", &["greenhouse"]),
        ("lever", &["lever.co", "hire.lever"]),
        ("smartrecruiters", &["smartrecruiters"]),
        ("icims", &["icims"]),
        ("taleo", &["taleo", "oraclecloud"]),
        ("bamboohr", &["bamboohr"]),
        ("dayforce", &["dayforce", "ceridian"]),
        ("ashby", &["ashbyhq", "ashby"]),
        ("successfactors", &["successfactors"]),
        ("ukg", &["ukg", "ultipro"]),
        ("adp", &["adp.com", "workforcenow"]),
    ];
    for (_family, needles) in ATS_FAMILIES {
        if needles.iter().any(|n| hint.contains(n)) {
            return needles
                .iter()
                .any(|n| from_l.contains(n) || combined_l.contains(n));
        }
    }

    false
}

/// Extrait un code de vérification ATS (4 à 8 chiffres, `\d{4,8}`) depuis un courriel entrant.
///
/// - Ignore tout courriel sans contexte OTP/vérification.
/// - Applique un filtrage strict sur `domain_hint` (si fourni) pour rejeter tout OTP sans rapport.
/// - Ignore les couleurs hexadécimales `#123456` et les années (`2020`–`2039`) en repli nu.
pub fn extract_ats_otp_code(
    from_addr: &str,
    subject: &str,
    raw_body: &str,
    is_html: bool,
    domain_hint: Option<&str>,
) -> Option<String> {
    let clean_body = if is_html {
        strip_html_for_otp(raw_body)
    } else {
        raw_body
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(MAX_SNIPPET_CHARS)
            .collect()
    };

    let from_l = from_addr.trim().to_lowercase();
    let subj_l = subject.trim().to_lowercase();
    let body_l = clean_body.to_lowercase();
    let combined_l = format!("{} {} {}", from_l, subj_l, body_l);

    const OTP_CUES: &[&str] = &[
        "verification code",
        "verify your email",
        "verify your account",
        "security code",
        "confirmation code",
        "one-time",
        "one time",
        "passcode",
        "otp",
        "code de vérification",
        "code de verification",
        "code de confirmation",
        "code de sécurité",
        "code de securite",
        "code à usage unique",
        "code a usage unique",
        "vérifier votre adresse",
        "verifier votre adresse",
        "pin code",
        "validation code",
        "code de validation",
    ];
    if !OTP_CUES.iter().any(|cue| combined_l.contains(cue)) {
        return None;
    }

    if let Some(hint) = domain_hint.map(str::trim).filter(|h| !h.is_empty())
        && !matches_domain_hint(&from_l, &combined_l, hint)
    {
        return None;
    }

    let search_text = format!("{} {}", subject, clean_body);

    // 1. Priorité maximale : 4 à 8 chiffres immédiatement après un mot-clé OTP/code/vérification
    static RE_CONTEXT_OTP: OnceLock<Regex> = OnceLock::new();
    let re_ctx = RE_CONTEXT_OTP.get_or_init(|| {
        Regex::new(r"(?i)(?:code|pin|otp|passcode|vérification|verification|confirmation|validation)[^0-9#]{0,45}\b([0-9]{4,8})\b")
            .expect("regex context otp")
    });
    if let Some(cap) = re_ctx.captures(&search_text)
        && let Some(m) = cap.get(1)
    {
        let cand = m.as_str();
        if !is_likely_year(cand) {
            return Some(cand.to_string());
        }
    }

    // 2. Repli : bloc isolé de 6 chiffres (format ATS le plus courant), non précédé de `#`
    static RE_PLAIN_6: OnceLock<Regex> = OnceLock::new();
    let re_6 = RE_PLAIN_6.get_or_init(|| {
        Regex::new(r"(?:^|[^0-9A-Za-z#])([0-9]{6})(?:[^0-9A-Za-z]|$)").expect("regex plain 6")
    });
    if let Some(cap) = re_6.captures(&search_text)
        && let Some(m) = cap.get(1)
    {
        return Some(m.as_str().to_string());
    }

    // 3. Repli élargi : 4 à 8 chiffres isolés (hors années 2020..=2039 et couleurs hex)
    static RE_PLAIN_4_8: OnceLock<Regex> = OnceLock::new();
    let re_4_8 = RE_PLAIN_4_8.get_or_init(|| {
        Regex::new(r"(?:^|[^0-9A-Za-z#])([0-9]{4,8})(?:[^0-9A-Za-z]|$)").expect("regex plain 4-8")
    });
    for cap in re_4_8.captures_iter(&search_text) {
        if let Some(m) = cap.get(1) {
            let cand = m.as_str();
            if !is_likely_year(cand) {
                return Some(cand.to_string());
            }
        }
    }

    None
}

fn is_likely_year(digits: &str) -> bool {
    digits.len() == 4
        && digits
            .parse::<u16>()
            .map(|y| (2020..=2039).contains(&y))
            .unwrap_or(false)
}

/// Calcule l'horodatage UNIX minimum acceptable pour un courriel OTP en combinant
/// la fenêtre `max_age_mins` (défaut 5 min) et l'éventuel `requested_at_unix` retourné par `worker.py`
/// (avec une tolérance d'horloge de 60 s pour ne jamais rater un courriel arrivé à la limite).
pub fn compute_otp_min_timestamp(
    now_ts: i64,
    requested_at_unix: Option<f64>,
    max_age_mins: i64,
) -> i64 {
    let window_floor = now_ts - max_age_mins.max(1) * 60;
    match requested_at_unix {
        Some(req) if req.is_finite() && req > 0.0 => {
            let req_floor = (req as i64).saturating_sub(60);
            window_floor.max(req_floor)
        }
        _ => window_floor,
    }
}

fn build_rustls_client_config() -> Arc<rustls::ClientConfig> {
    install_rustls_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(config)
}

/// Interroge `INBOX` en **lecture seule** (`EXAMINE INBOX`, `rustls`) pour extraire le code OTP ATS
/// (4 à 8 chiffres) le plus récent reçu dans les `max_age_mins` dernières minutes (typiquement 5 min)
/// et postérieur à `requested_at_unix` (si fourni), filtré sur `domain_hint`.
pub async fn fetch_recent_ats_otp_code(
    cfg: &ImapOtpConfig,
    domain_hint: Option<&str>,
    requested_at_unix: Option<f64>,
    max_age_mins: i64,
) -> Result<Option<OtpCodeMatch>, String> {
    let addr = format!("{}:{}", cfg.imap_host, cfg.imap_port);
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr))
        .await
        .map_err(|_| "timeout connexion TCP IMAP".to_string())?
        .map_err(|e| format!("connexion TCP IMAP impossible ({})", e.kind()))?;

    let server_name = ServerName::try_from(cfg.imap_host.clone())
        .map_err(|_| "nom d'hôte IMAP invalide pour TLS".to_string())?;
    let connector = TlsConnector::from(build_rustls_client_config());
    let tls_stream =
        tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
            .await
            .map_err(|_| "timeout handshake TLS IMAP".to_string())?
            .map_err(|e| format!("handshake TLS IMAP rustls échoué ({})", e.kind()))?;

    let client = async_imap::Client::new(tls_stream);
    let mut session = client
        .login(&cfg.gmail_user, &cfg.gmail_app_password)
        .await
        .map_err(|(e, _)| format!("authentification IMAP refusée ({})", e))?;

    // EXAMINE ouvre INBOX strictement en lecture seule (aucune modification des drapeaux \Seen)
    let _ = session
        .examine("INBOX")
        .await
        .map_err(|e| format!("examine INBOX OTP échoué ({})", e))?;

    let since_date = (chrono::Utc::now() - chrono::Duration::days(1))
        .format("%d-%b-%Y")
        .to_string();
    let uid_set = session
        .uid_search(format!("SINCE {}", since_date))
        .await
        .map_err(|e| format!("UID SEARCH OTP échoué ({})", e))?;

    let mut recent_uids: Vec<u32> = uid_set.into_iter().collect();
    recent_uids.sort_unstable();
    if recent_uids.len() > 25 {
        let start = recent_uids.len() - 25;
        recent_uids = recent_uids[start..].to_vec();
    }
    if recent_uids.is_empty() {
        let _ = session.logout().await;
        return Ok(None);
    }

    let uid_list_str = recent_uids
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let now_ts = chrono::Utc::now().timestamp();
    let min_ts = compute_otp_min_timestamp(now_ts, requested_at_unix, max_age_mins);
    let parser = MessageParser::default();
    let mut best: Option<OtpCodeMatch> = None;

    {
        let mut fetches = session
            .uid_fetch(&uid_list_str, "(UID RFC822)")
            .await
            .map_err(|e| format!("UID FETCH OTP échoué ({})", e))?;

        while let Some(fetch) = fetches
            .try_next()
            .await
            .map_err(|e| format!("lecture stream IMAP OTP ({})", e))?
        {
            let Some(raw_bytes) = fetch.body() else {
                continue;
            };
            let Some(parsed) = parser.parse(raw_bytes) else {
                continue;
            };

            let msg_ts = parsed.date().map(|d| d.to_timestamp()).unwrap_or(now_ts);
            if msg_ts < min_ts {
                continue;
            }

            let from_addr = parsed
                .from()
                .and_then(|a| a.first())
                .and_then(|addr| addr.address())
                .unwrap_or("")
                .trim()
                .to_lowercase();
            let subject = parsed
                .subject()
                .unwrap_or("(sans objet)")
                .trim()
                .to_string();
            let (raw_body, is_html) = if let Some(txt) = parsed.body_text(0) {
                (txt.into_owned(), false)
            } else if let Some(html) = parsed.body_html(0) {
                (html.into_owned(), true)
            } else {
                (String::new(), false)
            };

            if let Some(code) =
                extract_ats_otp_code(&from_addr, &subject, &raw_body, is_html, domain_hint)
            {
                let replace = best
                    .as_ref()
                    .map(|prev| msg_ts >= prev.timestamp)
                    .unwrap_or(true);
                if replace {
                    best = Some(OtpCodeMatch {
                        code,
                        from_addr,
                        subject,
                        timestamp: msg_ts,
                    });
                }
            }
        }
    }

    let _ = session.logout().await;
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_4_to_8_digit_ats_otp_and_filters_by_domain_hint() {
        // 1. Code 6 chiffres Workday correspondant au domain_hint
        let code_wd = extract_ats_otp_code(
            "noreply@myworkday.com",
            "Verify your email address — Desjardins Careers",
            "<html><body style=\"color:#123456\"><p>Your verification code is <b>482917</b>. Valid for 10 minutes.</p></body></html>",
            true,
            Some("desjardins.wd3.myworkdayjobs.com"),
        );
        assert_eq!(code_wd.as_deref(), Some("482917"));

        // 2. Code 8 chiffres Greenhouse correspondant au hint
        let code_gh = extract_ats_otp_code(
            "no-reply@greenhouse-mail.io",
            "Security code for your application",
            "Please enter confirmation code 90451278 to continue.",
            false,
            Some("boards.greenhouse.io"),
        );
        assert_eq!(code_gh.as_deref(), Some("90451278"));

        // 3. Code 4 chiffres (hors année 2026)
        let code_4 = extract_ats_otp_code(
            "careers@nordsecure.ca",
            "Code de vérification 2026",
            "Votre code de vérification est 7391.",
            false,
            Some("nordsecure.ca"),
        );
        assert_eq!(code_4.as_deref(), Some("7391"));

        // 4. Rejet strict d'un OTP sans rapport (ex. GitHub) lorsque domain_hint = desjardins
        let unrelated = extract_ats_otp_code(
            "noreply@github.com",
            "Your GitHub verification code",
            "Your one-time verification code is 654321.",
            false,
            Some("desjardins.wd3.myworkdayjobs.com"),
        );
        assert_eq!(
            unrelated, None,
            "un OTP GitHub ne doit jamais être extrait pour un portail Desjardins/Workday"
        );

        // 5. Rejet d'un courriel ordinaire sans contexte OTP
        let non_otp = extract_ats_otp_code(
            "recrutement@nordsecure.ca",
            "Votre facture 2026",
            "Référence dossier #987654, merci de votre intérêt.",
            false,
            Some("nordsecure.ca"),
        );
        assert_eq!(non_otp, None);
    }

    #[test]
    fn compute_otp_min_timestamp_honors_requested_at_and_5min_window() {
        let now = 1_750_000_600_i64;
        // Sans requested_at -> fenêtre exacte de 5 minutes
        assert_eq!(compute_otp_min_timestamp(now, None, 5), now - 300);
        // requested_at récent (il y a 20 s) -> filtre plus strict que 5 min (avec 60 s de tolérance horloge)
        let req_recent = (now - 20) as f64;
        assert_eq!(
            compute_otp_min_timestamp(now, Some(req_recent), 5),
            now - 80
        );
        // requested_at très ancien (> 5 min) -> plafonné par la fenêtre de 5 min
        let req_old = (now - 900) as f64;
        assert_eq!(compute_otp_min_timestamp(now, Some(req_old), 5), now - 300);
    }
}
