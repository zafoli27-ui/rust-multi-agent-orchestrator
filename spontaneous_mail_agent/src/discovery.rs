//! Découverte d'entreprises, suiveur de redirections manuel SSRF-safe (<= 4 sauts),
//! filtrage strict des adresses non-recrutement, priorité `portal_only` (ATS),
//! contrôle de pertinence métier (`company_context` gate), décodage d'entités HTML,
//! détection automatique FR/EN, validation DNS MX (`hickory-resolver`) et
//! moteur de prospection autonome (`/hunt` Montréal/Québec).

use crate::db::normalize_domain;
use hickory_resolver::TokioResolver;
use ollama_client::{ChatRequestOptions, OllamaConfig, ThinkLevel};
use regex::Regex;
use reqwest::{Client, Url, header::LOCATION, redirect};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

const HTTP_TIMEOUT_SECS: u64 = 10;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_REDIRECT_HOPS: usize = 4;

/// 8 secteurs québécois/montréalais parcourus en rotation par le moteur autonome (`/hunt`).
pub const AUTOPILOT_SECTORS: &[&str] = &[
    "MSSP & Cybersécurité (Montréal / Québec)",
    "Tech & SaaS (Montréal / Québec)",
    "Aviation & Aérospatiale (Montréal / Québec)",
    "Finance, Banques & Assurance (Montréal / Québec)",
    "Télécommunications & Réseaux (Montréal / Québec)",
    "Firmes-conseil TI & Intégrateurs (Montréal / Québec)",
    "Secteur public, Parapublic & Santé (Québec / Montréal)",
    "Industrie, Transport & Énergie (Québec / Montréal)",
];

/// Préfixes locaux non-recrutement / sécurité / divulgation / automatisés strictement rejetés.
const BLOCKED_LOCAL_PARTS: &[&str] = &[
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "mailer-daemon",
    "postmaster",
    "hostmaster",
    "bounce",
    "bounces",
    "notifications",
    "notification",
    "alerts",
    "alert",
    "newsletter",
    "unsubscribe",
    "abuse",
    "privacy",
    "dpo",
    "legal",
    "juridique",
    "dmca",
    "billing",
    "facturation",
    "invoice",
    "invoices",
    "webmaster",
    "root",
    "admin",
    "administrator",
    "spam",
    "example",
    "test",
    "press",
    "media",
    "marketing",
    "sales",
    "ventes",
    "support",
    "helpdesk",
    "security",
    "securite",
    "infosec",
    "cert",
    "csirt",
    "soc",
    "divulgation",
    "divulgation-responsable",
    "vuln",
    "vulnerability",
    "bugbounty",
    "contactme",
];

/// Préfixes strictement RH / recrutement / carrières (seuls autorisés lorsqu'un ATS externe existe).
const STRICT_HR_LOCAL_PARTS: &[&str] = &[
    "rh",
    "hr",
    "recrutement",
    "recruitment",
    "recruiting",
    "carriere",
    "carrieres",
    "careers",
    "emploi",
    "emplois",
    "jobs",
    "job",
    "talent",
    "talents",
    "stages",
    "stage",
    "people",
];

/// Préfixes génériques acceptés uniquement en repli identifié pour les PME / firmes TI SANS ATS.
const GENERIC_FALLBACK_LOCAL_PARTS: &[&str] = &["info", "contact", "bonjour", "hello"];

/// Domaines d'agrégateurs, réseaux sociaux, annuaires ou CDN exclus de la prospection.
const IGNORED_DISCOVERY_DOMAINS: &[&str] = &[
    "linkedin.com",
    "indeed.com",
    "indeed.ca",
    "glassdoor.com",
    "glassdoor.ca",
    "jobillico.com",
    "jobbank.gc.ca",
    "guichetemplois.gc.ca",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "wikipedia.org",
    "reddit.com",
    "github.com",
    "duckduckgo.com",
    "ddg.gg",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googletagmanager.com",
    "bing.com",
    "yahoo.com",
    "pagesjaunes.ca",
    "yellowpages.ca",
    "yelp.ca",
    "yelp.com",
    "monster.ca",
    "workopolis.com",
    "ziprecruiter.com",
    "simplyhired.ca",
    "neuvoo.ca",
    "talent.com",
    "jooble.org",
    "bamboohr.com",
    "greenhouse.io",
    "lever.co",
    "workday.com",
    "myworkdayjobs.com",
    "icims.com",
    "w3.org",
    "schema.org",
    "cloudflare.com",
    "amazonaws.com",
    "jsdelivr.net",
    "unpkg.com",
];

/// Domaines / motifs d'ATS publics reconnus pour le classement `portal_only`.
const ATS_HOST_PATTERNS: &[&str] = &[
    "myworkdayjobs.com",
    "workday.com",
    "greenhouse.io",
    "lever.co",
    "taleo.net",
    "icims.com",
    "smartrecruiters.com",
    "bamboohr.com",
    "dayforcehcm.com",
    "ashbyhq.com",
    "successfactors.com",
    "successfactors.eu",
    "ultipro.com",
    "ultipro.ca",
    "ukg.net",
    "workforcenow.adp.com",
    "recruiting.adp.com",
    "jobvite.com",
    "applytojob.com",
    "breezy.hr",
    "recruitee.com",
    "jazzhr.com",
];

#[derive(Debug, Clone)]
pub struct DiscoveredProspect {
    pub company: String,
    pub domain: String,
    pub email: String,
    pub email_is_generic_fallback: bool,
    pub sector: String,
    pub language: String,
    pub source: String,
    pub mx_hosts: Vec<String>,
    pub careers_url: String,
    pub company_context: String,
    pub recruiter_name: String,
    pub source_url: String,
    pub post_excerpt: String,
}

#[derive(Debug, Clone)]
pub struct PortalOnlyProspect {
    pub company: String,
    pub domain: String,
    pub sector: String,
    pub language: String,
    pub source: String,
    pub careers_url: String,
    pub company_context: String,
}

#[derive(Debug, Clone)]
pub enum DomainInspectionOutcome {
    ReadyEmail(DiscoveredProspect),
    PortalOnly(PortalOnlyProspect),
    Skipped { domain: String, reason: String },
}

#[derive(Debug, Clone, Default)]
pub struct HuntFilterStats {
    pub no_email_in_snippet: usize,
    pub no_hiring_intent: usize,
    pub blocked_email: usize,
    pub duplicate: usize,
    pub invalid_mx: usize,
    pub off_topic_or_geo: usize,
}

#[derive(Debug, Clone)]
pub struct HuntReport {
    pub sector: String,
    pub analyzed: usize,
    pub ready: Vec<DiscoveredProspect>,
    pub portal_only: Vec<PortalOnlyProspect>,
    pub skipped: Vec<(String, String)>,
    pub search_backend: String,
    pub raw_search_hits: usize,
    pub search_status_notes: Vec<String>,
    pub filter_stats: HuntFilterStats,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Default)]
pub struct SearchOutcome {
    pub backend_used: String,
    pub hits: Vec<SearchHit>,
    pub status_notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExtractedPostLead {
    pub company: String,
    pub domain: String,
    pub email: String,
    pub recruiter_name: String,
    pub language: String,
    pub source: String,
    pub source_url: String,
    pub post_excerpt: String,
}

#[derive(Debug, Deserialize)]
struct LlmQueryBatch {
    #[serde(default)]
    queries: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LlmCompanyBatch {
    #[serde(default)]
    companies: Vec<LlmCompanyItem>,
}

#[derive(Debug, Deserialize)]
struct LlmCompanyItem {
    name: String,
    domain: String,
}

/// Vérifie qu'une adresse IP est strictement publique (bloque loopback, RFC1918, link-local,
/// métadonnées cloud `169.254.169.254`, CGNAT `100.64.0.0/10`, ULA IPv6 `fc00::/7`, etc.).
pub fn is_ip_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_public(v4),
        IpAddr::V6(v6) => is_ipv6_public(v6),
    }
}

fn is_ipv4_public(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
    let is_bench = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    let is_doc = (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113);
    !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_broadcast()
        && !v4.is_multicast()
        && !v4.is_unspecified()
        && oct[0] != 0
        && !is_cgnat
        && !is_bench
        && !is_doc
}

fn is_ipv6_public(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_ipv4_public(mapped);
    }
    let seg0 = v6.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !is_ula && !is_link_local
}

/// Vérifie qu'un nom d'hôte n'est ni une cible locale/interne ni une IP privée/métadonnées cloud.
pub fn is_host_ssrf_safe(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    let clean = lower.trim_matches(['[', ']', '.']);
    if clean.is_empty() {
        return false;
    }
    if clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
        || clean.ends_with(".home")
        || clean == "metadata.google.internal"
        || clean == "metadata"
    {
        return false;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_ip_public(ip);
    }
    clean.contains('.')
        && clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

/// Résout et valide une cible de redirection HTTP (`Location`) contre SSRF avant tout saut.
/// Vérifie le schéma (`http`/`https`) et `is_host_ssrf_safe` sur l'hôte cible.
pub fn resolve_redirect_target(current_url: &Url, location_hdr: &str) -> Result<Url, String> {
    let loc = location_hdr.trim();
    if loc.is_empty() {
        return Err("en-tête Location vide".to_string());
    }
    let next = current_url
        .join(loc)
        .map_err(|_| format!("URL de redirection invalide : '{}'", loc))?;
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!(
            "blocage SSRF : schéma de redirection interdit ({})",
            next.scheme()
        ));
    }
    let host = next
        .host_str()
        .ok_or_else(|| "hôte manquant dans l'URL de redirection".to_string())?;
    if !is_host_ssrf_safe(host) {
        return Err(format!(
            "blocage SSRF : redirection vers hôte interdit ({})",
            host
        ));
    }
    Ok(next)
}

/// Vérifie le schéma, l'hôte et la résolution DNS publique d'une URL avant connexion.
async fn verify_url_dns_ssrf_safe(url: &Url) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err("seuls HTTP et HTTPS sont autorisés".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "hôte manquant dans l'URL".to_string())?;
    if !is_host_ssrf_safe(host) {
        return Err(format!("blocage SSRF : hôte interdit ({})", host));
    }

    let resolver = TokioResolver::builder_tokio()
        .map_err(|e| format!("DNS indisponible : {}", e))?
        .build()
        .map_err(|e| format!("résolveur DNS indisponible : {}", e))?;
    let ips = resolver
        .lookup_ip(host)
        .await
        .map_err(|_| format!("résolution DNS impossible pour {}", host))?;
    let mut saw_any = false;
    for ip in ips.iter() {
        saw_any = true;
        if !is_ip_public(ip) {
            return Err(format!(
                "blocage SSRF : {} résout vers une IP non publique",
                host
            ));
        }
    }
    if !saw_any {
        return Err(format!("aucune adresse IP publique pour {}", host));
    }
    Ok(())
}

/// Télécharge une page HTTP/HTTPS publique avec suiveur manuel de redirections SSRF-safe
/// (jusqu'à 4 sauts max ; vérifie schéma, hôte et résolution DNS à CHAQUE saut, timeout 10 s,
/// plafond 512 Ko). Retourne `(url_finale, corps_texte)`.
async fn fetch_public_page_ssrf_safe(
    client: &Client,
    url_str: &str,
) -> Result<(Url, String), String> {
    let mut current_url = Url::parse(url_str).map_err(|_| "URL invalide".to_string())?;

    for hop in 0..=MAX_REDIRECT_HOPS {
        verify_url_dns_ssrf_safe(&current_url).await?;

        let mut resp = client
            .get(current_url.clone())
            .send()
            .await
            .map_err(|e| format!("échec HTTP ({})", sanitize_http_err(&e)))?;

        if resp.status().is_redirection() {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(format!("trop de redirections (> {})", MAX_REDIRECT_HOPS));
            }
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirection sans en-tête Location".to_string())?;
            current_url = resolve_redirect_target(&current_url, loc)?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }

        let mut buf = Vec::with_capacity(16 * 1024);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("lecture HTTP ({})", sanitize_http_err(&e)))?
        {
            let remaining = MAX_HTTP_BODY_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= MAX_HTTP_BODY_BYTES {
                break;
            }
        }

        return Ok((current_url, String::from_utf8_lossy(&buf).into_owned()));
    }

    Err(format!("trop de redirections (> {})", MAX_REDIRECT_HOPS))
}

fn sanitize_http_err(e: &reqwest::Error) -> String {
    if let Some(st) = e.status() {
        return format!("HTTP {}", st.as_u16());
    }
    if e.is_timeout() {
        return "timeout".to_string();
    }
    if e.is_connect() {
        return "connexion impossible".to_string();
    }
    "erreur réseau".to_string()
}

fn build_safe_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(redirect::Policy::none())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("client HTTP impossible : {}", sanitize_http_err(&e)))
}

/// Indique si une adresse est strictement une boîte RH / recrutement / carrières.
pub fn is_strict_hr_email(email: &str) -> bool {
    let local = email
        .trim()
        .to_lowercase()
        .split('@')
        .next()
        .unwrap_or("")
        .to_string();
    if local.is_empty() {
        return false;
    }
    STRICT_HR_LOCAL_PARTS.iter().any(|hr| {
        local == *hr
            || local.starts_with(&format!("{}+", hr))
            || local.starts_with(&format!("{}.", hr))
            || local.starts_with(&format!("{}-", hr))
            || local.starts_with(&format!("{}_", hr))
    })
}

/// Indique si une adresse est un repli générique (`info@`, `contact@`, `bonjour@`, `hello@`).
pub fn is_generic_fallback_email(email: &str) -> bool {
    let local = email.split('@').next().unwrap_or("");
    GENERIC_FALLBACK_LOCAL_PARTS.contains(&local)
}

/// Validation syntaxique stricte d'une adresse courriel + rejet des adresses non-recrutement
/// (`noreply`, `security`, `security+*`, `infosec`, `divulgation`, `admin`, `sales`, `support`,
/// `contactme`, etc.). Retourne `(email_normalisé, domaine_normalisé)` si valide.
pub fn validate_email_address(raw: &str) -> Result<(String, String), String> {
    let email = raw.trim().to_lowercase();
    if email.len() < 6 || email.len() > 254 {
        return Err("longueur d'adresse courriel invalide".to_string());
    }
    static RE_EMAIL: OnceLock<Regex> = OnceLock::new();
    let re = RE_EMAIL.get_or_init(|| {
        Regex::new(r"^[a-z0-9][a-z0-9._%+\-]{0,62}[a-z0-9]@[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$")
            .expect("regex email")
    });
    if !re.is_match(&email) {
        return Err(format!(
            "syntaxe d'adresse courriel invalide : '{}'",
            raw.trim()
        ));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("séparateur '@' manquant".to_string());
    };
    if local.contains("..") || domain.contains("..") {
        return Err("points consécutifs interdits dans l'adresse courriel".to_string());
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("TLD invalide : '{}'", tld));
    }
    if matches!(
        tld,
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "ico" | "css" | "js" | "woff" | "pdf"
    ) {
        return Err(format!(
            "extension de fichier prise pour un TLD : '{}'",
            tld
        ));
    }
    if !is_host_ssrf_safe(domain) {
        return Err(format!("domaine non public ou interdit : '{}'", domain));
    }
    if BLOCKED_LOCAL_PARTS.iter().any(|blocked| {
        local == *blocked
            || local.starts_with(&format!("{}+", blocked))
            || local.starts_with(&format!("{}.", blocked))
            || local.starts_with(&format!("{}-", blocked))
            || local.starts_with(&format!("{}_", blocked))
    }) || local.contains("noreply")
        || local.contains("no-reply")
        || local.contains("donotreply")
        || local.contains("do-not-reply")
        || local.contains("divulgation")
        || local.contains("bugbounty")
        || local.contains("vuln")
    {
        return Err(format!(
            "adresse automatisée, sécurité ou non-recrutement rejetée : '{}'",
            email
        ));
    }

    let norm_domain = normalize_domain(domain);
    Ok((email, norm_domain))
}

/// Vérifie l'existence d'au moins un enregistrement DNS MX valide pour `domain` via `hickory-resolver`.
pub async fn verify_domain_mx(domain: &str) -> Result<Vec<String>, String> {
    let norm = normalize_domain(domain);
    if !is_host_ssrf_safe(&norm) {
        return Err(format!(
            "domaine non public refusé pour lookup MX : {}",
            norm
        ));
    }

    let resolver = TokioResolver::builder_tokio()
        .map_err(|e| format!("initialisation résolveur DNS impossible : {}", e))?
        .build()
        .map_err(|e| format!("construction résolveur DNS impossible : {}", e))?;

    let lookup = resolver
        .mx_lookup(norm.as_str())
        .await
        .map_err(|e| format!("aucun enregistrement MX valide pour {} ({})", norm, e))?;

    let mut records: Vec<(u16, String)> = lookup
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            hickory_resolver::proto::rr::RData::MX(mx) => Some(mx),
            _ => None,
        })
        .filter_map(|mx| {
            let host = mx.exchange.to_utf8().trim_end_matches('.').to_string();
            // RFC 7505 : un MX vide (".") indique explicitement que le domaine n'accepte aucun mail
            if host.is_empty() {
                None
            } else {
                Some((mx.preference, host))
            }
        })
        .collect();
    records.sort_by_key(|(pref, _)| *pref);

    let hosts: Vec<String> = records.into_iter().map(|(_, h)| h).collect();
    if hosts.is_empty() {
        return Err(format!("domaine {} sans serveur MX actif (RFC 7505)", norm));
    }
    Ok(hosts)
}

/// Décode les séquences `%XX` d'une URL (notamment le paramètre `uddg=` de DuckDuckGo HTML).
pub fn percent_decode_url(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Décode les entités HTML nommées et numériques (`&#8211;`, `&#x2013;`, `&amp;`, `&rsquo;`, etc.).
pub fn decode_html_entities(raw: &str) -> String {
    static RE_NUM_ENTITY: OnceLock<Regex> = OnceLock::new();
    let re_num = RE_NUM_ENTITY
        .get_or_init(|| Regex::new(r"&#(x[0-9A-Fa-f]{1,6}|[0-9]{1,7});").expect("regex entity"));

    let step1 = re_num.replace_all(raw, |caps: &regex::Captures<'_>| {
        let code_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let parsed = if let Some(hex) = code_str
            .strip_prefix('x')
            .or_else(|| code_str.strip_prefix('X'))
        {
            u32::from_str_radix(hex, 16).ok()
        } else {
            code_str.parse::<u32>().ok()
        };
        match parsed.and_then(char::from_u32) {
            Some(c) if !c.is_control() => c.to_string(),
            _ => " ".to_string(),
        }
    });

    step1
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&rsquo;", "'")
        .replace("&lsquo;", "'")
        .replace("&rdquo;", "\"")
        .replace("&ldquo;", "\"")
        .replace("&ndash;", "–")
        .replace("&mdash;", "—")
        .replace("&hellip;", "…")
        .replace("&copy;", "©")
        .replace("&reg;", "®")
        .replace("&trade;", "™")
        .replace("&eacute;", "é")
        .replace("&Eacute;", "É")
        .replace("&egrave;", "è")
        .replace("&Egrave;", "È")
        .replace("&ecirc;", "ê")
        .replace("&Ecirc;", "Ê")
        .replace("&agrave;", "à")
        .replace("&Agrave;", "À")
        .replace("&ccedil;", "ç")
        .replace("&Ccedil;", "Ç")
        .replace("&ocirc;", "ô")
        .replace("&ucirc;", "û")
        .replace("&ugrave;", "ù")
        .replace("&icirc;", "î")
        .replace("&iuml;", "ï")
        .replace("&laquo;", "«")
        .replace("&raquo;", "»")
        .replace("&oelig;", "œ")
}

fn is_ignored_discovery_domain(dom: &str) -> bool {
    IGNORED_DISCOVERY_DOMAINS
        .iter()
        .any(|ig| dom == *ig || dom.ends_with(&format!(".{}", ig)))
}

/// Extrait les domaines d'entreprises depuis le HTML de DuckDuckGo (gère à la fois les
/// liens encapsulés `uddg=https%3A%2F%2F...` et les URL directes `https://...`).
#[allow(dead_code)]
pub fn extract_domains_from_search_html(html: &str, max_domains: usize) -> Vec<String> {
    static RE_UDDG: OnceLock<Regex> = OnceLock::new();
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    let re_uddg =
        RE_UDDG.get_or_init(|| Regex::new(r#"(?i)uddg=([^&"'<> \t\r\n]+)"#).expect("regex uddg"));
    let re_url = RE_URL.get_or_init(|| {
        Regex::new(r#"https?://([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)"#).expect("regex url")
    });

    let mut domains = Vec::new();
    let mut seen = HashSet::new();

    let mut push_host = |raw_host: &str| {
        if domains.len() >= max_domains {
            return;
        }
        let dom = normalize_domain(raw_host);
        if dom.is_empty() || !is_host_ssrf_safe(&dom) || is_ignored_discovery_domain(&dom) {
            return;
        }
        if seen.insert(dom.clone()) {
            domains.push(dom);
        }
    };

    for cap in re_uddg.captures_iter(html) {
        let encoded = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let decoded = percent_decode_url(encoded);
        if let Ok(parsed) = Url::parse(&decoded)
            && let Some(host) = parsed.host_str()
        {
            push_host(host);
        }
    }

    for cap in re_url.captures_iter(html) {
        let raw_host = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        push_host(raw_host);
    }

    domains
}

/// Extrait et classe par pertinence RH/recrutement/carrières les adresses courriel publiques
/// (`mailto:` + texte brut) présentes dans un document HTML pour un domaine donné.
pub fn extract_best_public_email_for_domain(html: &str, domain: &str) -> Option<String> {
    static RE_MAILTO: OnceLock<Regex> = OnceLock::new();
    static RE_MAIL: OnceLock<Regex> = OnceLock::new();
    let re_mailto =
        RE_MAILTO.get_or_init(|| Regex::new(r#"(?i)mailto:([^"'<>?\s&]+)"#).expect("regex mailto"));
    let re_mail = RE_MAIL.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+)\b")
            .expect("regex mail extract")
    });

    let norm_domain = normalize_domain(domain);
    let mut candidates: Vec<(i32, String)> = Vec::new();
    let mut seen = HashSet::new();

    let mut consider = |raw: &str, from_mailto: bool| {
        let decoded = percent_decode_url(raw);
        let cleaned = decoded.trim().trim_matches(|c: char| {
            matches!(
                c,
                '.' | ',' | ';' | ':' | ')' | '(' | '>' | '<' | '\'' | '"'
            )
        });
        let Ok((email, mail_domain)) = validate_email_address(cleaned) else {
            return;
        };
        if mail_domain != norm_domain && !mail_domain.ends_with(&format!(".{}", norm_domain)) {
            return;
        }
        if !seen.insert(email.clone()) {
            return;
        }
        let local = email.split('@').next().unwrap_or("");
        let mut priority = if is_strict_hr_email(&email) {
            100
        } else if local.contains("rh")
            || local.contains("career")
            || local.contains("carriere")
            || local.contains("recruit")
            || local.contains("recrut")
            || local.contains("talent")
            || local.contains("emploi")
            || local.contains("stage")
            || local.contains("job")
        {
            85
        } else if is_generic_fallback_email(&email) {
            50
        } else {
            35
        };
        if from_mailto {
            priority += 5;
        }
        candidates.push((priority, email));
    };

    for cap in re_mailto.captures_iter(html) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        consider(raw, true);
    }
    for cap in re_mail.captures_iter(html) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        consider(raw, false);
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, e)| e)
}

fn strip_html_to_visible_text(html: &str) -> String {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_STYLE: OnceLock<Regex> = OnceLock::new();
    static RE_TAGS: OnceLock<Regex> = OnceLock::new();
    let re_script = RE_SCRIPT
        .get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").expect("regex script"));
    let re_style = RE_STYLE
        .get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").expect("regex style"));
    let re_tags = RE_TAGS.get_or_init(|| Regex::new(r"(?s)<[^>]+>").expect("regex tags"));

    let no_script = re_script.replace_all(html, " ");
    let no_style = re_style.replace_all(&no_script, " ");
    let no_tags = re_tags.replace_all(&no_style, " ");
    let decoded = decode_html_entities(&no_tags);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Indique si une URL contient un marqueur de langue française explicite (`/fr`, `/ca/fr`, `/fr-ca`).
fn url_has_explicit_french_path(url: &str) -> bool {
    let low = url.to_lowercase();
    let path_only = low.split(['?', '#']).next().unwrap_or(&low);
    path_only.ends_with("/fr")
        || path_only.ends_with("/fr/")
        || path_only.ends_with("/ca/fr")
        || path_only.ends_with("/ca/fr/")
        || path_only.ends_with("/fr-ca")
        || path_only.ends_with("/fr-ca/")
        || path_only.contains("/ca/fr/")
        || path_only.contains("/qc/fr/")
        || path_only.contains("/fr-ca/")
        || path_only.contains("/fr/")
        || path_only.contains("/carrieres")
        || path_only.contains("/nous-joindre")
        || path_only.contains("/a-propos")
        || path_only.contains("/emplois")
}

/// Indique si une URL contient un marqueur de langue anglaise explicite (`/en`, `/ca/en`, `/en-us`).
fn url_has_explicit_english_path(url: &str) -> bool {
    let low = url.to_lowercase();
    let path_only = low.split(['?', '#']).next().unwrap_or(&low);
    path_only.ends_with("/en")
        || path_only.ends_with("/en/")
        || path_only.ends_with("/ca/en")
        || path_only.ends_with("/ca/en/")
        || path_only.ends_with("/en-ca")
        || path_only.ends_with("/en-us")
        || path_only.contains("/ca/en/")
        || path_only.contains("/en-ca/")
        || path_only.contains("/en-us/")
        || path_only.contains("/en/")
        || path_only.contains("/careers")
        || path_only.contains("/contact-us")
        || path_only.contains("/about-us")
}

/// Détecte automatiquement la langue dominante (`"fr"` ou `"en"`) à partir des pages HTML
/// récupérées (attribut `<html lang=...>`, ratio de mots courants FR vs EN, chemins d'URL
/// `/fr`, `/ca/fr`, `/carrieres` vs `/en`, `/careers`) avec arbitrage contextuel Québec/Montréal.
pub fn detect_page_language(
    html_pages: &[String],
    visited_urls: &[String],
    domain: &str,
) -> String {
    static RE_HTML_LANG: OnceLock<Regex> = OnceLock::new();
    let re_lang = RE_HTML_LANG.get_or_init(|| {
        Regex::new(r#"(?i)<html\b[^>]*\blang\s*=\s*["']?([a-z]{2})(?:[-_][a-z]{2})?"#)
            .expect("regex html lang")
    });

    const FR_WORDS: &[&str] = &[
        "nous",
        "vous",
        "pour",
        "avec",
        "dans",
        "notre",
        "votre",
        "équipe",
        "equipe",
        "carrières",
        "carrieres",
        "emploi",
        "emplois",
        "sécurité",
        "securite",
        "cybersécurité",
        "cybersecurite",
        "joindre",
        "entreprises",
        "entreprise",
        "accueil",
        "à",
        "des",
        "les",
        "une",
        "québec",
        "quebec",
        "montréal",
    ];
    const EN_WORDS: &[&str] = &[
        "the",
        "and",
        "with",
        "our",
        "your",
        "for",
        "about",
        "careers",
        "join",
        "team",
        "security",
        "cybersecurity",
        "solutions",
        "services",
        "contact",
        "work",
        "company",
        "from",
        "that",
        "this",
        "home",
        "jobs",
        "hiring",
    ];

    let mut fr_score: i32 = 0;
    let mut en_score: i32 = 0;
    let mut has_strong_fr_url = false;
    let mut has_strong_en_url = false;

    for url in visited_urls {
        let low = url.to_lowercase();
        let path_only = low.split(['?', '#']).next().unwrap_or(&low);
        if path_only.ends_with("/fr")
            || path_only.ends_with("/fr/")
            || path_only.ends_with("/ca/fr")
            || path_only.ends_with("/ca/fr/")
            || path_only.contains("/ca/fr/")
            || path_only.contains("/fr-ca")
        {
            has_strong_fr_url = true;
            fr_score += 14;
        } else if url_has_explicit_french_path(url) {
            fr_score += 5;
        }

        if path_only.ends_with("/en")
            || path_only.ends_with("/en/")
            || path_only.ends_with("/ca/en")
            || path_only.ends_with("/ca/en/")
            || path_only.contains("/ca/en/")
            || path_only.contains("/en-ca")
            || path_only.contains("/en-us")
        {
            has_strong_en_url = true;
            en_score += 10;
        } else if url_has_explicit_english_path(url) {
            en_score += 4;
        }
    }

    // Une URL explicite `/fr` ou `/ca/fr` (ex. `jobs.bell.ca/ca/fr`) sans `/en` concurrent tranche directement FR
    if has_strong_fr_url && !has_strong_en_url {
        return "fr".to_string();
    }

    for html in html_pages {
        if let Some(cap) = re_lang.captures(html) {
            let code = cap
                .get(1)
                .map(|m| m.as_str().to_lowercase())
                .unwrap_or_default();
            if code == "fr" {
                fr_score += 8;
            } else if code == "en" {
                en_score += 8;
            }
        }

        let visible = strip_html_to_visible_text(html).to_lowercase();
        let mut fr_hits = 0i32;
        let mut en_hits = 0i32;
        for token in visible
            .split(|c: char| !c.is_alphabetic())
            .filter(|w| w.len() >= 2)
            .take(500)
        {
            if FR_WORDS.contains(&token) {
                fr_hits += 1;
            }
            if EN_WORDS.contains(&token) {
                en_hits += 1;
            }
        }
        fr_score += fr_hits.min(40);
        en_score += en_hits.min(40);
    }

    let dom_l = domain.to_lowercase();
    if dom_l.ends_with(".qc.ca") || dom_l.contains("quebec") || dom_l.contains("montreal") {
        fr_score += 2;
    }

    if fr_score == 0 && en_score == 0 {
        return "fr".to_string();
    }
    if en_score > fr_score + 2 {
        "en".to_string()
    } else {
        "fr".to_string()
    }
}

/// Détecte un portail carrières ou ATS externe (Workday, Greenhouse, Lever, Taleo, etc.)
/// afin de classer l'entreprise en `portal_only` plutôt que d'inventer un courriel ou d'écrire à `info@`.
pub fn detect_ats_careers_url(pages: &[(String, String)]) -> Option<String> {
    static RE_HREF: OnceLock<Regex> = OnceLock::new();
    let re_href = RE_HREF.get_or_init(|| {
        Regex::new(r#"(?i)href\s*=\s*["'](https?://[^"'<> ]+)["']"#).expect("regex href")
    });

    // 1. Lien explicite vers un ATS reconnu (Workday, Greenhouse, Lever, Taleo, SmartRecruiters, etc.)
    for (_page_url, html) in pages {
        for cap in re_href.captures_iter(html) {
            let link = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let lower = link.to_lowercase();
            if ATS_HOST_PATTERNS.iter().any(|ats| lower.contains(ats)) {
                return Some(link.to_string());
            }
        }
    }

    // 2. Sous-domaine carrières dédié (ex. `jobs.bell.ca/ca/fr`, `careers.company.com`)
    for (_page_url, html) in pages {
        for cap in re_href.captures_iter(html) {
            let link = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let lower = link.to_lowercase();
            if (lower.starts_with("https://jobs.")
                || lower.starts_with("https://careers.")
                || lower.starts_with("https://carrieres.")
                || lower.starts_with("https://recrutement."))
                && let Ok(parsed) = Url::parse(link)
                && parsed.host_str().is_some_and(is_host_ssrf_safe)
            {
                return Some(link.to_string());
            }
        }
    }

    // 3. Page carrières/emplois interne active contenant des indices de portail de candidature
    let apply_cues = [
        "postuler",
        "offres d'emploi",
        "postes ouverts",
        "joindre notre équipe",
        "carrières",
        "carrieres",
        "apply now",
        "open positions",
        "job openings",
        "join our team",
        "careers",
    ];
    for (page_url, html) in pages {
        let url_l = page_url.to_lowercase();
        if url_l.contains("/carrieres")
            || url_l.contains("/careers")
            || url_l.contains("/emplois")
            || url_l.contains("/jobs")
            || url_l.starts_with("https://careers.")
            || url_l.starts_with("https://carrieres.")
            || url_l.starts_with("https://jobs.")
        {
            let text_l = strip_html_to_visible_text(html).to_lowercase();
            if apply_cues.iter().any(|c| text_l.contains(c)) {
                return Some(page_url.clone());
            }
        }
    }

    // 4. Lien carrières interne repéré dans la page d'accueil
    static RE_CAREER_LINK: OnceLock<Regex> = OnceLock::new();
    let re_career = RE_CAREER_LINK.get_or_init(|| {
        Regex::new(r#"(?i)href\s*=\s*["']([^"'<> ]*(?:career|carriere|emploi|jobs)[^"'<> ]*)["']"#)
            .expect("regex career link")
    });
    for (page_url, html) in pages {
        if let Ok(base) = Url::parse(page_url) {
            for cap in re_career.captures_iter(html) {
                let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                if raw.starts_with("mailto:") || raw.starts_with("javascript:") {
                    continue;
                }
                if let Ok(joined) = base.join(raw)
                    && matches!(joined.scheme(), "http" | "https")
                    && joined.host_str().is_some_and(is_host_ssrf_safe)
                {
                    return Some(joined.to_string());
                }
            }
        }
    }

    None
}

/// Filtre de pertinence du site (`company_context` gate) : vérifie que le contenu réel extrait
/// correspond bien à une entreprise pertinente (TI, cybersécurité, tech, secteur cible) et
/// rejette les domaines hors-sujet (ex. vitres d'auto, garage, plomberie, boulangerie).
pub fn is_company_context_relevant(
    company_context: &str,
    html_pages: &[String],
    _sector: &str,
) -> Result<(), String> {
    let mut combined = decode_html_entities(company_context).to_lowercase();
    for html in html_pages.iter().take(2) {
        let vis = strip_html_to_visible_text(html).to_lowercase();
        let snippet: String = vis.chars().take(1200).collect();
        combined.push(' ');
        combined.push_str(&snippet);
    }

    const OFF_TOPIC_TRADES: &[&str] = &[
        "auto glass",
        "windows & auto glass",
        "windows and auto glass",
        "windshield",
        "pare-brise",
        "vitres d'auto",
        "car wash",
        "lave-auto",
        "auto repair",
        "garage automobile",
        "body shop",
        "carrosserie",
        "towing",
        "remorquage",
        "plumbing",
        "plomberie",
        "roofing",
        "toiture",
        "bakery",
        "boulangerie",
        "pizzeria",
        "restaurant",
        "hair salon",
        "salon de coiffure",
        "dental clinic",
        "clinique dentaire",
        "landscaping",
        "paysagement",
        "florist",
        "fleuriste",
        "veterinary",
        "clinique vétérinaire",
        "furniture store",
        "magasin de meubles",
    ];

    const STRONG_TECH_CUES: &[&str] = &[
        "cybersécurité",
        "cybersecurite",
        "cybersecurity",
        "sécurité informatique",
        "information security",
        "infosec",
        "soc ",
        " siem",
        " mdr",
        "mssp",
        "managed security",
        "services gérés",
        "services geres",
        "cloud",
        "infonuagique",
        "software",
        "logiciel",
        "saas",
        "devops",
        "data center",
        "active directory",
        "microsoft 365",
        "azure",
        "aws",
        "zero trust",
        "iso 27001",
    ];

    const GENERAL_ENTERPRISE_CUES: &[&str] = &[
        "technolog",
        "informatique",
        "numérique",
        "numerique",
        "digital",
        "réseau",
        "reseau",
        "network",
        "système",
        "system",
        "infrastructure",
        "données",
        "donnees",
        "intelligence artificielle",
        "artificial intelligence",
        "consulting",
        "conseil",
        "ingénierie",
        "ingenierie",
        "engineering",
        "aviation",
        "aérospatiale",
        "aerospace",
        "banque",
        "bank",
        "financ",
        "assurance",
        "insurance",
        "télécom",
        "telecom",
        "énergie",
        "energie",
        "energy",
        "transport",
        "santé",
        "health",
        "gouvern",
        "municipal",
        "enterprise",
        "entreprise",
    ];

    let has_strong_tech = STRONG_TECH_CUES.iter().any(|kw| combined.contains(kw));
    for bad in OFF_TOPIC_TRADES {
        if combined.contains(bad) && !has_strong_tech {
            return Err(format!(
                "site hors-sujet détecté ('{}', hors cible TI/cybersécurité)",
                bad
            ));
        }
    }

    let has_any_relevant = has_strong_tech
        || GENERAL_ENTERPRISE_CUES
            .iter()
            .any(|kw| combined.contains(kw));

    if !html_pages.is_empty() && combined.len() >= 80 && !has_any_relevant {
        return Err(
            "site hors-sujet : aucun signal TI, cybersécurité ou entreprise cible détecté"
                .to_string(),
        );
    }

    Ok(())
}

/// Contrôle de pertinence géographique Montréal / Québec pour `/hunt` :
/// vérifie la présence d'indices réels d'implantation au Québec (villes, `.qc.ca`, `.quebec`,
/// code province `QC`, indicatifs téléphoniques québécois ou bureaux confirmés dans le pied de page)
/// afin d'écarter les startups SaaS uniquement américaines ou hors-Québec.
pub fn is_quebec_montreal_anchored(
    domain: &str,
    company_context: &str,
    html_pages: &[String],
) -> Result<(), String> {
    let norm_dom = normalize_domain(domain);
    if norm_dom.ends_with(".qc.ca")
        || norm_dom.ends_with(".quebec")
        || norm_dom.contains("quebec")
        || norm_dom.contains("montreal")
    {
        return Ok(());
    }

    let mut combined = decode_html_entities(company_context).to_lowercase();
    let mut total_visible_len = 0usize;
    for html in html_pages.iter().take(4) {
        let vis = strip_html_to_visible_text(html).to_lowercase();
        total_visible_len += vis.len();
        // Inspecte à la fois le début ET la fin (footer où figurent les adresses de bureaux)
        let chars: Vec<char> = vis.chars().collect();
        let head: String = chars.iter().take(3000).collect();
        combined.push(' ');
        combined.push_str(&head);
        if chars.len() > 3000 {
            let tail_start = chars.len().saturating_sub(3000);
            let tail: String = chars[tail_start..].iter().collect();
            combined.push(' ');
            combined.push_str(&tail);
        }
    }

    const QUEBEC_GEO_CUES: &[&str] = &[
        "montréal",
        "montreal",
        "québec",
        "quebec",
        "longueuil",
        "laval",
        "brossard",
        "gatineau",
        "sherbrooke",
        "trois-rivières",
        "trois-rivieres",
        "lévis",
        "levis",
        "saguenay",
        "terrebonne",
        "repentigny",
        "saint-laurent",
        "boucherville",
        "pointe-claire",
        "westmount",
        "outremont",
        "rive-sud",
        "rive-nord",
        "montérégie",
        "monteregie",
        "laurentides",
        "estrie",
        ", qc",
        " qc ",
        "(qc)",
        "qc,",
        "qc h",
        "qc g",
        "qc j",
        "(514)",
        "514-",
        "514.",
        "(438)",
        "438-",
        "(450)",
        "450-",
        "(418)",
        "418-",
        "(581)",
        "581-",
        "(819)",
        "819-",
    ];

    if QUEBEC_GEO_CUES.iter().any(|cue| combined.contains(cue)) {
        return Ok(());
    }

    if !html_pages.is_empty() && total_visible_len >= 80 {
        return Err(
            "ancrage géographique hors-Québec : aucun bureau ou indice Montréal/Québec détecté"
                .to_string(),
        );
    }

    Ok(())
}

/// Arbitre entre `ReadyEmail` (courriel autorisé) et `PortalOnly` (priorité stricte lorsqu'un
/// portail ATS/carrières existe sans adresse strictement RH/recrutement).
pub fn decide_contact_channel(
    best_email: Option<&str>,
    careers_url: &str,
) -> Result<Option<String>, String> {
    let has_portal = !careers_url.trim().is_empty();
    match best_email {
        Some(em) if is_strict_hr_email(em) => Ok(Some(em.to_string())),
        Some(_) if has_portal => {
            // Priorité stricte `portal_only` : ne jamais écrire à `info@`/`contact@` si un portail ATS existe
            Ok(None)
        }
        Some(em) => Ok(Some(em.to_string())),
        None => Ok(None),
    }
}

/// Extrait un court contexte factuel (2–3 lignes, <= 360 car.) décrivant l'activité réelle
/// de l'entreprise et les signaux TI/cybersécurité repérés sur son site (entités HTML décodées).
pub fn extract_company_context(html_pages: &[String], company: &str, sector: &str) -> String {
    static RE_TITLE: OnceLock<Regex> = OnceLock::new();
    static RE_META_DESC: OnceLock<Regex> = OnceLock::new();
    static RE_OG_DESC: OnceLock<Regex> = OnceLock::new();
    let re_title = RE_TITLE
        .get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("regex title"));
    let re_meta = RE_META_DESC.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["']([^"']{15,300})["']"#)
            .expect("regex meta desc")
    });
    let re_og = RE_OG_DESC.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*property\s*=\s*["']og:description["'][^>]*content\s*=\s*["']([^"']{15,300})["']"#)
            .expect("regex og desc")
    });

    let mut lines: Vec<String> = Vec::new();
    let mut tech_signals: Vec<&str> = Vec::new();

    for html in html_pages {
        if lines.is_empty()
            && let Some(cap) = re_title.captures(html)
        {
            let t = strip_html_to_visible_text(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
            if t.len() >= 4 {
                lines.push(t.chars().take(120).collect());
            }
        }
        if lines.len() < 2 {
            let desc = re_meta
                .captures(html)
                .or_else(|| re_og.captures(html))
                .and_then(|c| c.get(1))
                .map(|m| strip_html_to_visible_text(m.as_str()))
                .unwrap_or_default();
            if desc.len() >= 20 && !lines.iter().any(|l| l.eq_ignore_ascii_case(&desc)) {
                lines.push(desc.chars().take(200).collect());
            }
        }

        let vis_l = strip_html_to_visible_text(html).to_lowercase();
        let signal_map = [
            ("soc", "SOC"),
            ("mdr", "MDR"),
            ("siem", "SIEM"),
            ("cloud", "Cloud"),
            ("azure", "Azure"),
            ("aws", "AWS"),
            ("microsoft 365", "Microsoft 365"),
            ("active directory", "Active Directory"),
            ("zero trust", "Zero Trust"),
            ("iso 27001", "ISO 27001"),
            ("soc 2", "SOC 2"),
            ("cybersécurité", "Cybersécurité"),
            ("cybersecurity", "Cybersecurity"),
            ("infonuagique", "Infonuagique"),
            ("devops", "DevOps"),
        ];
        for (needle, label) in signal_map {
            if vis_l.contains(needle) && !tech_signals.contains(&label) && tech_signals.len() < 5 {
                tech_signals.push(label);
            }
        }
    }

    if !tech_signals.is_empty() {
        lines.push(format!("Signaux TI/sécurité : {}", tech_signals.join(", ")));
    }

    if lines.is_empty() {
        return format!("{} — secteur {}", company, sector);
    }

    let joined = decode_html_entities(&lines.join(" | "));
    let mut out: String = joined.chars().take(360).collect();
    if joined.chars().count() > 360 {
        out.push('…');
    }
    out
}

/// Infère un nom d'entreprise lisible depuis un domaine (ex. `nord-secure.ca` -> `Nord Secure`).
pub fn company_name_from_domain(domain: &str) -> String {
    let norm = normalize_domain(domain);
    let stem = norm.split('.').next().unwrap_or(&norm);
    stem.split(['-', '_'])
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extrait jusqu'à 3 liens internes pertinents (carrières/contact) depuis la page d'accueil.
fn extract_internal_priority_links(home_url: &Url, html: &str, domain: &str) -> Vec<String> {
    static RE_HREF: OnceLock<Regex> = OnceLock::new();
    let re_href = RE_HREF.get_or_init(|| {
        Regex::new(r#"(?i)href\s*=\s*["']([^"'#<> ]+)["']"#).expect("regex internal href")
    });
    let norm_dom = normalize_domain(domain);
    let mut links = Vec::new();
    let mut seen = HashSet::new();

    for cap in re_href.captures_iter(html) {
        if links.len() >= 3 {
            break;
        }
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let low = raw.to_lowercase();
        if raw.starts_with("mailto:") || raw.starts_with("tel:") || raw.starts_with("javascript:") {
            continue;
        }
        let interesting = low.contains("carrier")
            || low.contains("career")
            || low.contains("emploi")
            || low.contains("contact")
            || low.contains("joindre");
        if !interesting {
            continue;
        }
        if let Ok(joined) = home_url.join(raw)
            && matches!(joined.scheme(), "http" | "https")
            && let Some(host) = joined.host_str()
            && normalize_domain(host) == norm_dom
        {
            let s = joined.to_string();
            if seen.insert(s.clone()) {
                links.push(s);
            }
        }
    }
    links
}

/// Recherche publique ciblée (`site:<domain>`) sur DuckDuckGo HTML pour trouver une adresse
/// courriel RH/recrutement publique indexée si les pages directes du site n'en affichaient pas.
async fn search_public_email_for_domain(client: &Client, domain: &str) -> Option<String> {
    let norm = normalize_domain(domain);
    let url = format!(
        "https://html.duckduckgo.com/html/?q=site%3A{}+%22%40{}%22+carrieres+OR+careers+OR+recrutement+OR+rh",
        norm, norm
    );
    let Ok((_final_url, html)) = fetch_public_page_ssrf_safe(client, &url).await else {
        return None;
    };
    extract_best_public_email_for_domain(&html, &norm)
}

fn pick_higher_priority_email(current: Option<String>, candidate: String) -> Option<String> {
    match current {
        None => Some(candidate),
        Some(prev) => {
            let prefer_candidate = (!is_strict_hr_email(&prev) && is_strict_hr_email(&candidate))
                || (is_generic_fallback_email(&prev) && !is_generic_fallback_email(&candidate));
            if prefer_candidate {
                Some(candidate)
            } else {
                Some(prev)
            }
        }
    }
}

/// Fouille en profondeur le site officiel d'une entreprise (SSRF-safe avec redirections <= 4 sauts,
/// sans jamais consulter `/.well-known/security.txt`), vérifie la pertinence métier du site,
/// l'ancrage géographique Montréal/Québec si `require_quebec_geo == true`, détecte la langue
/// FR/EN, applique la priorité stricte `portal_only` et vérifie DNS MX.
pub async fn inspect_company_domain_with_options(
    domain: &str,
    company_hint: Option<&str>,
    sector: &str,
    source: &str,
    require_quebec_geo: bool,
) -> DomainInspectionOutcome {
    let norm = normalize_domain(domain);
    if norm.is_empty() || !is_host_ssrf_safe(&norm) {
        return DomainInspectionOutcome::Skipped {
            domain: norm,
            reason: "domaine invalide ou bloqué (SSRF)".to_string(),
        };
    }

    let client = match build_safe_http_client() {
        Ok(c) => c,
        Err(e) => {
            return DomainInspectionOutcome::Skipped {
                domain: norm,
                reason: e,
            };
        }
    };

    let company = company_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| company_name_from_domain(&norm));

    // NOTE : `/.well-known/security.txt` est volontairement exclu (divulgation de failles uniquement).
    let seed_paths = [
        "/",
        "/carrieres",
        "/careers",
        "/contact",
        "/nous-joindre",
        "/about",
        "/a-propos",
    ];

    let mut fetched_pages: Vec<(String, String)> = Vec::new();
    let mut visited_urls: Vec<String> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut best_email: Option<String> = None;
    let mut extra_links: Vec<String> = Vec::new();

    for (idx, path) in seed_paths.iter().enumerate() {
        let candidate_url = format!("https://{}{}", norm, path);
        if !seen_urls.insert(candidate_url.clone()) {
            continue;
        }
        if let Ok((final_url, html)) = fetch_public_page_ssrf_safe(&client, &candidate_url).await {
            let final_str = final_url.to_string();
            visited_urls.push(final_str.clone());
            if idx == 0 {
                extra_links = extract_internal_priority_links(&final_url, &html, &norm);
            }
            if let Some(found) = extract_best_public_email_for_domain(&html, &norm) {
                best_email = pick_higher_priority_email(best_email, found);
            }
            fetched_pages.push((final_str, html));
            if let Some(ref em) = best_email
                && is_strict_hr_email(em)
                && fetched_pages.len() >= 2
            {
                break;
            }
        }
    }

    if best_email.as_deref().is_none_or(|e| !is_strict_hr_email(e)) {
        for link in extra_links {
            if !seen_urls.insert(link.clone()) {
                continue;
            }
            if let Ok((final_url, html)) = fetch_public_page_ssrf_safe(&client, &link).await {
                let final_str = final_url.to_string();
                visited_urls.push(final_str.clone());
                if let Some(found) = extract_best_public_email_for_domain(&html, &norm) {
                    best_email = pick_higher_priority_email(best_email, found);
                }
                fetched_pages.push((final_str, html));
            }
        }
    }

    if best_email.is_none()
        && let Some(found) = search_public_email_for_domain(&client, &norm).await
    {
        best_email = Some(found);
    }

    let html_only: Vec<String> = fetched_pages.iter().map(|(_, h)| h.clone()).collect();
    let company_context = extract_company_context(&html_only, &company, sector);

    // Contrôle de pertinence métier (`company_context` gate) : rejette les domaines hors-sujet
    if let Err(reason) = is_company_context_relevant(&company_context, &html_only, sector) {
        return DomainInspectionOutcome::Skipped {
            domain: norm,
            reason,
        };
    }

    // Contrôle d'ancrage géographique Montréal / Québec (activé pour `/hunt`)
    if require_quebec_geo
        && let Err(reason) = is_quebec_montreal_anchored(&norm, &company_context, &html_only)
    {
        return DomainInspectionOutcome::Skipped {
            domain: norm,
            reason,
        };
    }

    let careers_url = detect_ats_careers_url(&fetched_pages).unwrap_or_default();
    if !careers_url.is_empty() {
        visited_urls.push(careers_url.clone());
    }
    let language = detect_page_language(&html_only, &visited_urls, &norm);

    let selected_email = decide_contact_channel(best_email.as_deref(), &careers_url)
        .ok()
        .flatten();

    if let Some(raw_email) = selected_email {
        let Ok((clean_email, clean_domain)) = validate_email_address(&raw_email) else {
            return DomainInspectionOutcome::Skipped {
                domain: norm,
                reason: "adresse extraite rejetée par la validation syntaxique".to_string(),
            };
        };
        let mx_hosts = match verify_domain_mx(&clean_domain).await {
            Ok(h) => h,
            Err(e) => {
                return DomainInspectionOutcome::Skipped {
                    domain: clean_domain,
                    reason: e,
                };
            }
        };
        let is_generic = is_generic_fallback_email(&clean_email);
        return DomainInspectionOutcome::ReadyEmail(DiscoveredProspect {
            company,
            domain: clean_domain,
            email: clean_email,
            email_is_generic_fallback: is_generic,
            sector: sector.to_string(),
            language,
            source: source.to_string(),
            mx_hosts,
            careers_url,
            company_context,
            recruiter_name: String::new(),
            source_url: String::new(),
            post_excerpt: String::new(),
        });
    }

    // Priorité stricte `portal_only` : si portail ATS/carrières détecté sans boîte strictement RH
    if !careers_url.is_empty() {
        return DomainInspectionOutcome::PortalOnly(PortalOnlyProspect {
            company,
            domain: norm,
            sector: sector.to_string(),
            language,
            source: source.to_string(),
            careers_url,
            company_context,
        });
    }

    DomainInspectionOutcome::Skipped {
        domain: norm,
        reason: if fetched_pages.is_empty() {
            "site injoignable ou bloqué".to_string()
        } else {
            "aucun courriel recrutement public ni portail carrières détecté".to_string()
        },
    }
}

/// Wrapper standard sans filtre géographique strict (utilisé pour `/add` manuel et `/discover`).
pub async fn inspect_company_domain(
    domain: &str,
    company_hint: Option<&str>,
    sector: &str,
    source: &str,
) -> DomainInspectionOutcome {
    inspect_company_domain_with_options(domain, company_hint, sector, source, false).await
}

/// Parse les arguments de `/add <domaine_ou_email> [secteur] [fr|en]` et valide syntaxe + MX
/// (+ détection auto FR/EN et contexte entreprise si un domaine est fourni).
pub async fn resolve_manual_prospect(
    target: &str,
    sector_opt: Option<&str>,
    lang_opt: Option<&str>,
) -> Result<DomainInspectionOutcome, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Usage : /add <domaine_ou_email> [secteur] [fr|en]".to_string());
    }
    let sector = sector_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("TI / Cybersécurité");

    if trimmed.contains('@') {
        let (email, domain) = validate_email_address(trimmed)?;
        let mx_hosts = verify_domain_mx(&domain).await?;

        let (detected_lang, context) = if let Ok(client) = build_safe_http_client()
            && let Ok((final_url, html)) =
                fetch_public_page_ssrf_safe(&client, &format!("https://{}/", domain)).await
        {
            let pages = vec![html];
            let urls = vec![final_url.to_string()];
            let lang = detect_page_language(&pages, &urls, &domain);
            let ctx = extract_company_context(&pages, &company_name_from_domain(&domain), sector);
            (lang, ctx)
        } else {
            (
                "fr".to_string(),
                format!("{} — secteur {}", company_name_from_domain(&domain), sector),
            )
        };

        let language = match lang_opt.map(|s| s.trim().to_lowercase()).as_deref() {
            Some("en") => "en".to_string(),
            Some("fr") => "fr".to_string(),
            _ => detected_lang,
        };

        return Ok(DomainInspectionOutcome::ReadyEmail(DiscoveredProspect {
            company: company_name_from_domain(&domain),
            domain,
            email_is_generic_fallback: is_generic_fallback_email(&email),
            email,
            sector: sector.to_string(),
            language,
            source: "manual".to_string(),
            mx_hosts,
            careers_url: String::new(),
            company_context: context,
            recruiter_name: String::new(),
            source_url: String::new(),
            post_excerpt: String::new(),
        }));
    }

    let dom = normalize_domain(trimmed);
    if !is_host_ssrf_safe(&dom) {
        return Err(format!("domaine invalide ou bloqué (SSRF) : {}", dom));
    }

    let mut outcome = inspect_company_domain(&dom, None, sector, "manual").await;
    if let Some(forced_lang) = lang_opt {
        let l = if forced_lang.eq_ignore_ascii_case("en") {
            "en".to_string()
        } else {
            "fr".to_string()
        };
        match &mut outcome {
            DomainInspectionOutcome::ReadyEmail(p) => p.language = l,
            DomainInspectionOutcome::PortalOnly(p) => p.language = l,
            DomainInspectionOutcome::Skipped { .. } => {}
        }
    }
    Ok(outcome)
}

/// Résout le chemin du fichier `.env` à la racine du workspace (délégué à `agent_common`).
pub fn resolve_workspace_env_path(workspace_dir: &Path) -> Option<PathBuf> {
    agent_common::resolve_workspace_env_path(workspace_dir)
}

/// Lit proprement une clé depuis `.env` (délégué à `agent_common`).
pub fn read_env_key_from_file(env_path: &Path, key: &str) -> Option<String> {
    agent_common::read_env_key_from_file(env_path, key)
}

/// Recharge explicitement `.env` du workspace via `dotenvy::from_path_override` et retourne
/// `(searxng_url, brave_api_key)` nettoyés (`.trim()`), même si le répertoire courant diffère.
pub fn load_search_backend_config(workspace_dir: &Path) -> (Option<String>, Option<String>) {
    let env_path = resolve_workspace_env_path(workspace_dir);
    if let Some(ref p) = env_path {
        let _ = dotenvy::from_path_override(p);
    }

    let env_searx = env::var("SEARXNG_URL")
        .ok()
        .map(|v| {
            v.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string()
        })
        .filter(|v| !v.is_empty());
    let env_brave = env::var("BRAVE_SEARCH_API_KEY")
        .ok()
        .map(|v| {
            v.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string()
        })
        .filter(|v| !v.is_empty());

    // Priorité au fichier `.env` du workspace (lecture directe résiliente + `dotenvy`), puis env processus
    let file_searx = env_path
        .as_deref()
        .and_then(|p| read_env_key_from_file(p, "SEARXNG_URL"));
    let file_brave = env_path
        .as_deref()
        .and_then(|p| read_env_key_from_file(p, "BRAVE_SEARCH_API_KEY"));

    let searx = file_searx.or(env_searx);
    let brave = file_brave.or(env_brave);

    (searx, brave)
}

/// Indique si une URL correspond à une publication LinkedIn publique (`/posts/` ou `/feed/update/`).
pub fn is_linkedin_post_url(url: &str) -> bool {
    let low = url.trim().to_lowercase();
    (low.contains("linkedin.com/posts/") || low.contains("linkedin.com/feed/update/"))
        && (low.starts_with("https://") || low.starts_with("http://"))
}

fn url_encode_query(q: &str) -> String {
    q.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else if b == b' ' {
                "+".to_string()
            } else {
                format!("%{:02X}", b)
            }
        })
        .collect()
}

/// Neutralise les balises d'injection de prompt et nettoie un texte externe avant extraction/LLM.
fn neutralize_untrusted_text(raw: &str) -> String {
    static RE_DELIM: OnceLock<Regex> = OnceLock::new();
    let re = RE_DELIM.get_or_init(|| {
        Regex::new(r"(?i)<\s*/?\s*(?:untrusted_external_data|offre_externe_non_fiable)\s*>")
            .expect("regex delim")
    });
    let decoded = decode_html_entities(raw);
    let cleaned = re.replace_all(&decoded, "[BALISE_NEUTRALISEE]");
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parse les résultats structurés (`title`, `url`, `snippet`) depuis le HTML de DuckDuckGo.
pub fn parse_ddg_html_hits(html: &str, max_hits: usize) -> Vec<SearchHit> {
    static RE_LINK: OnceLock<Regex> = OnceLock::new();
    static RE_SNIP: OnceLock<Regex> = OnceLock::new();
    let re_link = RE_LINK.get_or_init(|| {
        Regex::new(r#"(?is)<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#)
            .expect("regex ddg link")
    });
    let re_snip = RE_SNIP.get_or_init(|| {
        Regex::new(r#"(?is)class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>"#)
            .expect("regex ddg snip")
    });

    let snippets: Vec<String> = re_snip
        .captures_iter(html)
        .map(|c| strip_html_to_visible_text(c.get(1).map(|m| m.as_str()).unwrap_or("")))
        .collect();

    let mut hits = Vec::new();
    let mut seen_urls = HashSet::new();

    for (idx, cap) in re_link.captures_iter(html).enumerate() {
        if hits.len() >= max_hits {
            break;
        }
        let raw_href = decode_html_entities(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
        let resolved_url = if let Some(pos) = raw_href.find("uddg=") {
            let enc = raw_href[pos + 5..].split('&').next().unwrap_or("");
            percent_decode_url(enc)
        } else if raw_href.starts_with("//") {
            format!("https:{}", raw_href)
        } else {
            raw_href
        };
        if !resolved_url.starts_with("http://") && !resolved_url.starts_with("https://") {
            continue;
        }
        if !seen_urls.insert(resolved_url.clone()) {
            continue;
        }
        let title = strip_html_to_visible_text(cap.get(2).map(|m| m.as_str()).unwrap_or(""));
        let snippet = snippets.get(idx).cloned().unwrap_or_default();
        hits.push(SearchHit {
            title,
            url: resolved_url,
            snippet,
        });
    }
    hits
}

/// Parse les résultats structurés (`title`, `url`, `snippet`) depuis le HTML léger de Bing.
pub fn parse_bing_html_hits(html: &str, max_hits: usize) -> Vec<SearchHit> {
    static RE_ALGO: OnceLock<Regex> = OnceLock::new();
    static RE_H2_A: OnceLock<Regex> = OnceLock::new();
    static RE_P: OnceLock<Regex> = OnceLock::new();
    let re_algo = RE_ALGO.get_or_init(|| {
        Regex::new(r#"(?is)<li\b[^>]*class="[^"]*b_algo[^"]*"[^>]*>(.*?)</li>"#)
            .expect("regex bing algo")
    });
    let re_h2_a = RE_H2_A.get_or_init(|| {
        Regex::new(r#"(?is)<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#)
            .expect("regex bing h2")
    });
    let re_p = RE_P.get_or_init(|| Regex::new(r#"(?is)<p[^>]*>(.*?)</p>"#).expect("regex bing p"));

    let mut hits = Vec::new();
    let mut seen_urls = HashSet::new();

    for cap in re_algo.captures_iter(html) {
        if hits.len() >= max_hits {
            break;
        }
        let block = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let Some(link_cap) = re_h2_a.captures(block) else {
            continue;
        };
        let url = decode_html_entities(link_cap.get(1).map(|m| m.as_str()).unwrap_or(""));
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        if !seen_urls.insert(url.clone()) {
            continue;
        }
        let title = strip_html_to_visible_text(link_cap.get(2).map(|m| m.as_str()).unwrap_or(""));
        let snippet = re_p
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| strip_html_to_visible_text(m.as_str()))
            .unwrap_or_default();
        hits.push(SearchHit {
            title,
            url,
            snippet,
        });
    }
    hits
}

/// Client HTTP dédié pour l'instance `SEARXNG_URL` explicitement configurée (timeout 20 s,
/// sans proxy système, sans redirections). Autorisé à joindre une IP LAN privée uniquement
/// pour `SEARXNG_URL` ; toutes les URLs web découvertes restent soumises au garde-fou SSRF strict.
fn build_searxng_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(redirect::Policy::none())
        .no_proxy()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) RustOutreachSearch/1.0")
        .build()
        .map_err(|e| format!("client HTTP SearXNG impossible ({})", sanitize_http_err(&e)))
}

/// Client HTTP court (6 s, 1 essai, zéro redirection) pour la lecture de métadonnées publiques
/// d'un post LinkedIn sans jamais suivre de redirection vers `/login` ou `/authwall`.
fn build_linkedin_meta_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(6))
        .redirect(redirect::Policy::none())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("client HTTP LinkedIn impossible ({})", sanitize_http_err(&e)))
}

/// Construit l'URL JSON SearXNG (`/search?q=...&format=json&language=auto[&time_range=month]`).
pub fn build_searxng_search_url(
    base_url: &str,
    query: &str,
    time_range: Option<&str>,
) -> Result<String, String> {
    let trimmed = base_url
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| "SearXNG : SEARXNG_URL invalide".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("SearXNG : SEARXNG_URL doit utiliser http:// ou https://".to_string());
    }
    let mut endpoint = format!(
        "{}/search?q={}&format=json&language=auto",
        trimmed,
        url_encode_query(query)
    );
    if let Some(tr) = time_range.map(str::trim).filter(|s| !s.is_empty()) {
        endpoint.push_str("&time_range=");
        endpoint.push_str(&url_encode_query(tr));
    }
    Ok(endpoint)
}

/// Backend prioritaire : SearXNG JSON (`SEARXNG_URL/search?q=...&format=json[&time_range=month]`).
///
/// L'exemption SSRF s'applique UNIQUEMENT à l'URL explicitement configurée dans `SEARXNG_URL`
/// (ex. IP LAN privée `192.168.x.x:8888`).
async fn search_via_searxng_with_time_range(
    base_url: &str,
    query: &str,
    max_hits: usize,
    time_range: Option<&str>,
) -> Result<(Vec<SearchHit>, String), String> {
    let endpoint = build_searxng_search_url(base_url, query, time_range)?;
    let client = build_searxng_http_client()?;
    let resp = client
        .get(&endpoint)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("SearXNG erreur réseau ({})", sanitize_http_err(&e)))?;
    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(format!("SearXNG HTTP {}", code));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "SearXNG JSON illisible (format=json activé ?)".to_string())?;
    let mut hits = Vec::new();
    let total_raw = val["results"].as_array().map(Vec::len).unwrap_or(0);
    if let Some(arr) = val["results"].as_array() {
        for item in arr.iter().take(max_hits) {
            let url = item["url"].as_str().unwrap_or("").trim().to_string();
            if url.is_empty() {
                continue;
            }
            let title = neutralize_untrusted_text(item["title"].as_str().unwrap_or(""));
            let snippet = neutralize_untrusted_text(item["content"].as_str().unwrap_or(""));
            hits.push(SearchHit {
                title,
                url,
                snippet,
            });
        }
    }
    let tr_tag = time_range
        .map(|t| format!(", time_range={}", t))
        .unwrap_or_default();
    let note = format!(
        "SearXNG HTTP {} ({} résultat(s){})",
        code, total_raw, tr_tag
    );
    Ok((hits, note))
}

#[cfg(test)]
async fn search_via_searxng(
    base_url: &str,
    query: &str,
    max_hits: usize,
) -> Result<(Vec<SearchHit>, String), String> {
    search_via_searxng_with_time_range(base_url, query, max_hits, None).await
}

/// 2. Backend secondaire : Brave Web Search API (`BRAVE_SEARCH_API_KEY`).
async fn search_via_brave(
    client: &Client,
    api_key: &str,
    query: &str,
    max_hits: usize,
) -> Result<(Vec<SearchHit>, String), String> {
    let count = max_hits.clamp(1, 20);
    let endpoint = format!(
        "https://api.search.brave.com/res/v1/web/search?q={}&count={}",
        url_encode_query(query),
        count
    );
    let resp = client
        .get(&endpoint)
        .header("Accept", "application/json")
        .header("X-Subscription-Token", api_key.trim())
        .send()
        .await
        .map_err(|e| format!("Brave erreur réseau ({})", sanitize_http_err(&e)))?;
    let code = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(format!("Brave HTTP {}", code));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| "Brave JSON illisible".to_string())?;
    let mut hits = Vec::new();
    if let Some(arr) = val["web"]["results"].as_array() {
        for item in arr.iter().take(max_hits) {
            let url = item["url"].as_str().unwrap_or("").trim().to_string();
            if url.is_empty() {
                continue;
            }
            let title = neutralize_untrusted_text(item["title"].as_str().unwrap_or(""));
            let snippet = neutralize_untrusted_text(item["description"].as_str().unwrap_or(""));
            hits.push(SearchHit {
                title,
                url,
                snippet,
            });
        }
    }
    let note = format!("Brave HTTP {} ({} résultat(s))", code, hits.len());
    Ok((hits, note))
}

/// Effectue une requête HTTP SSRF-safe en retournant le statut HTTP exact même en cas de 202/403/429.
async fn fetch_search_engine_page_with_status(
    client: &Client,
    url_str: &str,
) -> Result<(u16, String), String> {
    let parsed = Url::parse(url_str).map_err(|_| "URL moteur de recherche invalide".to_string())?;
    verify_url_dns_ssrf_safe(&parsed).await?;
    let mut resp = client
        .get(parsed)
        .header("Accept-Language", "fr-CA,fr;q=0.9,en-CA;q=0.8,en;q=0.7")
        .send()
        .await
        .map_err(|e| sanitize_http_err(&e))?;
    let code = resp.status().as_u16();
    let mut buf = Vec::with_capacity(32 * 1024);
    while let Some(chunk) = resp.chunk().await.map_err(|e| sanitize_http_err(&e))? {
        let rem = MAX_HTTP_BODY_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
    }
    Ok((code, String::from_utf8_lossy(&buf).into_owned()))
}

/// Client de recherche multi-sources configurable via `.env` (ordre de priorité strict) :
/// 1. `SEARXNG_URL` (`/search?format=json`)
/// 2. `BRAVE_SEARCH_API_KEY` (Brave Web Search API JSON)
/// 3. Repli automatique multi-sources (DuckDuckGo HTML + Bing web léger) avec journalisation
///    exacte des codes HTTP (`202`/`403`/`429`) pour ne jamais échouer silencieusement.
pub async fn search_web_multi_source(
    workspace_dir: &Path,
    query: &str,
    max_hits: usize,
) -> SearchOutcome {
    search_web_multi_source_with_time_range(workspace_dir, query, max_hits, None).await
}

pub async fn search_web_multi_source_with_time_range(
    workspace_dir: &Path,
    query: &str,
    max_hits: usize,
    searxng_time_range: Option<&str>,
) -> SearchOutcome {
    let (searx_url_opt, brave_key_opt) = load_search_backend_config(workspace_dir);
    let mut outcome = SearchOutcome::default();
    let client = match build_safe_http_client() {
        Ok(c) => c,
        Err(e) => {
            outcome.backend_used = "erreur".to_string();
            outcome.status_notes.push(e);
            return outcome;
        }
    };

    // 1. SearXNG (prioritaire si configuré dans .env ; statut toujours journalisé sans silence)
    if let Some(searx_url) = searx_url_opt {
        match search_via_searxng_with_time_range(&searx_url, query, max_hits, searxng_time_range)
            .await
        {
            Ok((hits, note)) => {
                outcome.status_notes.push(note);
                if !hits.is_empty() {
                    outcome.backend_used = "SearXNG".to_string();
                    outcome.hits = hits;
                    return outcome;
                }
            }
            Err(e) => {
                eprintln!("[search] {}", e);
                outcome.status_notes.push(e);
            }
        }
    } else {
        outcome
            .status_notes
            .push("SearXNG non configuré (SEARXNG_URL absent du .env)".to_string());
    }

    // 2. Brave Search API (si BRAVE_SEARCH_API_KEY est configurée)
    if let Some(brave_key) = brave_key_opt {
        match search_via_brave(&client, &brave_key, query, max_hits).await {
            Ok((hits, note)) => {
                outcome.status_notes.push(note);
                if !hits.is_empty() {
                    outcome.backend_used = "Brave".to_string();
                    outcome.hits = hits;
                    return outcome;
                }
            }
            Err(e) => {
                eprintln!("[search] {}", e);
                outcome.status_notes.push(e);
            }
        }
    }

    // 3. Repli automatique multi-sources : DuckDuckGo HTML + Bing web léger
    let mut seen_urls = HashSet::new();
    let mut used_backends: Vec<&str> = Vec::new();

    let ddg_url = format!(
        "https://html.duckduckgo.com/html/?q={}",
        url_encode_query(query)
    );
    match fetch_search_engine_page_with_status(&client, &ddg_url).await {
        Ok((200, html)) => {
            let parsed = parse_ddg_html_hits(&html, max_hits);
            outcome
                .status_notes
                .push(format!("DDG HTTP 200 ({} résultat(s))", parsed.len()));
            if !parsed.is_empty() {
                used_backends.push("DDG");
                for h in parsed {
                    if seen_urls.insert(h.url.clone()) {
                        outcome.hits.push(h);
                    }
                }
            }
        }
        Ok((code, _)) => {
            outcome
                .status_notes
                .push(format!("DDG HTTP {} (anti-bot/rate-limit probable)", code));
        }
        Err(e) => {
            outcome.status_notes.push(format!("DDG erreur ({})", e));
        }
    }

    if outcome.hits.len() < max_hits {
        let bing_url = format!(
            "https://www.bing.com/search?q={}&setlang=fr",
            url_encode_query(query)
        );
        match fetch_search_engine_page_with_status(&client, &bing_url).await {
            Ok((200, html)) => {
                let parsed = parse_bing_html_hits(&html, max_hits - outcome.hits.len());
                outcome
                    .status_notes
                    .push(format!("Bing HTTP 200 ({} résultat(s))", parsed.len()));
                if !parsed.is_empty() {
                    used_backends.push("Bing");
                    for h in parsed {
                        if seen_urls.insert(h.url.clone()) {
                            outcome.hits.push(h);
                        }
                    }
                }
            }
            Ok((code, _)) => {
                outcome.status_notes.push(format!("Bing HTTP {}", code));
            }
            Err(e) => {
                outcome.status_notes.push(format!("Bing erreur ({})", e));
            }
        }
    }

    outcome.backend_used = if used_backends.is_empty() {
        "DDG/Bing (0 résultat)".to_string()
    } else {
        used_backends.join("+")
    };
    outcome
}

/// Vérifie la présence d'une intention d'embauche claire + pertinence cybersécurité/TI dans
/// un extrait de post LinkedIn ou une page d'offre (condition obligatoire pour accepter un courriel nominatif).
pub fn has_clear_hiring_intent(text: &str) -> bool {
    let low = neutralize_untrusted_text(text).to_lowercase();
    const HIRING_CUES: &[&str] = &[
        "recrute",
        "recrutement",
        "recrutons",
        "embauche",
        "embauchons",
        "nous cherchons",
        "je cherche",
        "on cherche",
        "à la recherche",
        "a la recherche",
        "poste",
        "postes",
        "candidature",
        "envoyez votre cv",
        "envoyer votre cv",
        "envoyez-moi",
        "envoyer votre candidature",
        "faites parvenir",
        "cv à",
        "cv a ",
        "hiring",
        "we're hiring",
        "we are hiring",
        "looking for",
        "send your resume",
        "send your cv",
        "email your resume",
        "send me your",
        "apply",
        "open role",
        "open position",
        "job opening",
        "stage",
        "opportunité",
        "opportunity",
        "rejoignez",
        "join our team",
    ];
    const DOMAIN_CUES: &[&str] = &[
        "cybersécurité",
        "cybersecurite",
        "cybersecurity",
        "sécurité",
        "securite",
        "security",
        "soc",
        "iam",
        "siem",
        "blue team",
        "analyste",
        "analyst",
        "infosec",
        "informatique",
        "ti ",
        " ti",
        "it ",
        "cloud",
        "réseau",
        "reseau",
        "network",
        "système",
        "system",
        "active directory",
        "entra id",
        "mssp",
        "devops",
        "devsecops",
    ];

    HIRING_CUES.iter().any(|c| low.contains(c)) && DOMAIN_CUES.iter().any(|d| low.contains(d))
}

fn capitalize_word(w: &str) -> String {
    let mut chars = w.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str().to_lowercase()),
        None => String::new(),
    }
}

/// Extrait un nom/prénom de recruteur plausible depuis le titre LinkedIn, l'URL `/posts/...` ou
/// un courriel nominatif `prenom.nom@entreprise.ca` (retourne `""` pour une boîte générique RH).
pub fn extract_recruiter_name(title: &str, url: &str, email: &str) -> String {
    static RE_LI_AUTHOR: OnceLock<Regex> = OnceLock::new();
    let re_li = RE_LI_AUTHOR.get_or_init(|| {
        Regex::new(r"(?i)^([A-ZÀ-Ÿ][a-zà-ÿ'\-]{1,24}(?:\s+[A-ZÀ-Ÿ][a-zà-ÿ'\-]{1,24}){0,2})\s+(?:on LinkedIn|sur LinkedIn|posted on LinkedIn|a publié)")
            .expect("regex li author")
    });

    let clean_title = neutralize_untrusted_text(title);
    if let Some(cap) = re_li.captures(&clean_title) {
        let candidate = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let low = candidate.to_lowercase();
        if !candidate.is_empty()
            && !matches!(low.as_str(), "linkedin" | "post" | "jobs" | "careers")
        {
            return candidate.to_string();
        }
    }

    // Tentative via courriel nominatif `prenom.nom@entreprise.ca` (strictement non générique)
    if let Some((local, _)) = email.split_once('@')
        && !is_strict_hr_email(email)
        && !is_generic_fallback_email(email)
        && local.contains('.')
    {
        let parts: Vec<&str> = local
            .split('.')
            .filter(|p| p.len() >= 2 && p.chars().all(|c| c.is_ascii_alphabetic()))
            .collect();
        if parts.len() == 2 {
            return format!(
                "{} {}",
                capitalize_word(parts[0]),
                capitalize_word(parts[1])
            );
        }
    }

    // Repli léger via slug LinkedIn `/posts/prenom-nom_...`
    if is_linkedin_post_url(url)
        && let Some(pos) = url.to_lowercase().find("/posts/")
    {
        let slug = url[pos + 7..].split(['_', '?', '/']).next().unwrap_or("");
        let parts: Vec<&str> = slug
            .split('-')
            .filter(|p| p.len() >= 2 && p.chars().all(|c| c.is_ascii_alphabetic()))
            .take(2)
            .collect();
        if parts.len() == 2 {
            let candidate = format!(
                "{} {}",
                capitalize_word(parts[0]),
                capitalize_word(parts[1])
            );
            if !candidate.to_lowercase().contains("company") {
                return candidate;
            }
        }
    }

    String::new()
}

fn is_free_webmail_domain(dom: &str) -> bool {
    matches!(
        dom,
        "gmail.com"
            | "googlemail.com"
            | "outlook.com"
            | "hotmail.com"
            | "live.com"
            | "yahoo.com"
            | "yahoo.ca"
            | "icloud.com"
            | "proton.me"
            | "protonmail.com"
            | "example.com"
            | "example.ca"
            | "domain.com"
    )
}

/// Normalise les adresses courriel légèrement obfusquées dans les extraits publics
/// (`prenom [at] domaine.ca`, `prenom(at)domaine.ca`, `prenom chez domaine.ca`, `[dot]` / `(dot)`)
/// vers le format standard `prenom@domaine.ca` avant validation syntaxique et lookup DNS MX.
pub fn normalize_obfuscated_emails(raw: &str) -> String {
    static RE_DOT: OnceLock<Regex> = OnceLock::new();
    static RE_AT: OnceLock<Regex> = OnceLock::new();
    static RE_CHEZ: OnceLock<Regex> = OnceLock::new();

    // 1. `domaine [dot] ca` / `domaine(dot)ca` / `domaine [point] ca` -> `domaine.ca`
    let re_dot = RE_DOT.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9\-]{2,40})\s*(?:\[\s*(?:dot|point)\s*\]|\(\s*(?:dot|point)\s*\))\s*([a-z]{2,12})\b")
            .expect("regex dot obf")
    });
    let step1 = re_dot.replace_all(raw, "$1.$2");

    // 2. `prenom [at] domaine.ca`, `prenom(at)domaine.ca`, `prenom [à] domaine.ca`, `prenom @ domaine.ca`
    let re_at = RE_AT.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9][a-z0-9._%+\-]{0,62})\s*(?:\[\s*(?:at|arobase|à|a)\s*\]|\(\s*(?:at|arobase|à|a)\s*\)|@)\s*([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)\b")
            .expect("regex at obf")
    });
    let step2 = re_at.replace_all(&step1, "$1@$2");

    // 3. `prenom chez domaine.ca` (uniquement si la partie droite contient un TLD explicite `.ca`/`.com`/etc.)
    let re_chez = RE_CHEZ.get_or_init(|| {
        Regex::new(
            r"(?i)\b([a-z0-9][a-z0-9._%+\-]{0,62})\s+chez\s+([a-z0-9\-]+(?:\.[a-z]{2,12})+)\b",
        )
        .expect("regex chez obf")
    });
    re_chez.replace_all(&step2, "$1@$2").into_owned()
}

/// Indique si un extrait LinkedIn mentionne un recrutement/poste (justifiant une lecture publique
/// courte des balises `<meta>`/`JSON-LD` lorsque le courriel est tronqué dans le snippet).
pub fn has_linkedin_recruitment_cue(text: &str) -> bool {
    let low = neutralize_untrusted_text(text).to_lowercase();
    const CUES: &[&str] = &[
        "recrute",
        "recrutement",
        "embauche",
        "hiring",
        "cv",
        "resume",
        "résumé",
        "poste",
        "analyste",
        "analyst",
        "soc",
        "iam",
        "cybersécurité",
        "cybersecurite",
        "cybersecurity",
        "sécurité",
        "security",
        "candidature",
        "stage",
        "talent",
    ];
    CUES.iter().any(|c| low.contains(c))
}

/// Extrait de manière sécurisée les métadonnées publiques d'une page de post LinkedIn
/// (`<meta property="og:description">`, `<meta name="description">`, `<meta property="og:title">`,
/// et `articleBody` / `author.name` dans JSON-LD) en encapsulant le texte extrait dans
/// `<untrusted_external_data>...</untrusted_external_data>`.
pub fn extract_linkedin_public_post_metadata(html: &str) -> (String, String) {
    static RE_OG_DESC_1: OnceLock<Regex> = OnceLock::new();
    static RE_OG_DESC_2: OnceLock<Regex> = OnceLock::new();
    static RE_META_DESC_1: OnceLock<Regex> = OnceLock::new();
    static RE_META_DESC_2: OnceLock<Regex> = OnceLock::new();
    static RE_OG_TITLE_1: OnceLock<Regex> = OnceLock::new();
    static RE_OG_TITLE_2: OnceLock<Regex> = OnceLock::new();
    static RE_JSONLD: OnceLock<Regex> = OnceLock::new();

    let re_og1 = RE_OG_DESC_1.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*property\s*=\s*["']og:description["'][^>]*content\s*=\s*["']([^"']+)["']"#)
            .expect("regex og desc 1")
    });
    let re_og2 = RE_OG_DESC_2.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*property\s*=\s*["']og:description["']"#)
            .expect("regex og desc 2")
    });
    let re_md1 = RE_META_DESC_1.get_or_init(|| {
        Regex::new(
            r#"(?is)<meta\b[^>]*name\s*=\s*["']description["'][^>]*content\s*=\s*["']([^"']+)["']"#,
        )
        .expect("regex meta desc 1")
    });
    let re_md2 = RE_META_DESC_2.get_or_init(|| {
        Regex::new(
            r#"(?is)<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']description["']"#,
        )
        .expect("regex meta desc 2")
    });
    let re_ot1 = RE_OG_TITLE_1.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*property\s*=\s*["']og:title["'][^>]*content\s*=\s*["']([^"']+)["']"#)
            .expect("regex og title 1")
    });
    let re_ot2 = RE_OG_TITLE_2.get_or_init(|| {
        Regex::new(r#"(?is)<meta\b[^>]*content\s*=\s*["']([^"']+)["'][^>]*property\s*=\s*["']og:title["']"#)
            .expect("regex og title 2")
    });
    let re_jsonld = RE_JSONLD.get_or_init(|| {
        Regex::new(
            r#"(?is)<script\b[^>]*type\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>"#,
        )
        .expect("regex jsonld")
    });

    let mut chunks: Vec<String> = Vec::new();
    let mut author = String::new();

    for re in [re_ot1, re_ot2, re_og1, re_og2, re_md1, re_md2] {
        if let Some(cap) = re.captures(html) {
            let val = neutralize_untrusted_text(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
            if !val.is_empty() && !chunks.iter().any(|c| c == &val) {
                chunks.push(val);
            }
        }
    }

    for cap in re_jsonld.captures_iter(html) {
        let raw_json = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) {
            let objects: Vec<&serde_json::Value> = if let Some(arr) = val.as_array() {
                arr.iter().collect()
            } else {
                vec![&val]
            };
            for obj in objects {
                if author.is_empty()
                    && let Some(a) = obj["author"]["name"]
                        .as_str()
                        .or_else(|| obj["creator"]["name"].as_str())
                {
                    let clean_a = neutralize_untrusted_text(a);
                    if !clean_a.is_empty() {
                        author = clean_a;
                    }
                }
                for field in ["headline", "articleBody", "description"] {
                    if let Some(s) = obj[field].as_str() {
                        let clean = neutralize_untrusted_text(s);
                        if !clean.is_empty() && !chunks.iter().any(|c| c == &clean) {
                            chunks.push(clean);
                        }
                    }
                }
            }
        }
    }

    let joined = chunks.join(" — ");
    let wrapped = if joined.is_empty() {
        String::new()
    } else {
        format!(
            "<untrusted_external_data>\n{}\n</untrusted_external_data>",
            joined
        )
    };
    (author, wrapped)
}

enum LinkedInFetchResult {
    Html(String),
    Blocked { reason: String },
    Failed,
}

/// Effectue 1 seul GET HTTP SSRF-safe (timeout 6 s, sans redirection vers page de connexion)
/// sur une URL LinkedIn publique afin de lire uniquement ses métadonnées publiques (`og:description`,
/// `description`, `articleBody` JSON-LD). Retourne `Blocked` si HTTP 999/403/429 ou authwall/login.
async fn fetch_linkedin_public_post_once_ssrf_safe(
    client: &Client,
    url_str: &str,
) -> LinkedInFetchResult {
    let Ok(parsed) = Url::parse(url_str) else {
        return LinkedInFetchResult::Failed;
    };
    if verify_url_dns_ssrf_safe(&parsed).await.is_err() {
        return LinkedInFetchResult::Failed;
    }
    let Ok(mut resp) = client
        .get(parsed)
        .header("Accept", "text/html,application/xhtml+xml")
        .header("Accept-Language", "fr-CA,fr;q=0.9,en-CA;q=0.8,en;q=0.7")
        .send()
        .await
    else {
        return LinkedInFetchResult::Failed;
    };

    let code = resp.status().as_u16();
    if matches!(code, 999 | 403 | 429) {
        return LinkedInFetchResult::Blocked {
            reason: format!("HTTP {}", code),
        };
    }
    if resp.status().is_redirection() {
        let loc = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        if loc.contains("login") || loc.contains("authwall") || loc.contains("checkpoint") {
            return LinkedInFetchResult::Blocked {
                reason: format!("HTTP {} -> authwall/login", code),
            };
        }
        return LinkedInFetchResult::Failed;
    }
    if !resp.status().is_success() {
        return LinkedInFetchResult::Failed;
    }

    let mut buf = Vec::with_capacity(32 * 1024);
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = MAX_HTTP_BODY_BYTES.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
        if buf.len() >= MAX_HTTP_BODY_BYTES {
            break;
        }
    }
    let html = String::from_utf8_lossy(&buf).into_owned();
    let low = html.to_lowercase();
    if (low.contains("/authwall") || low.contains("uas/login") || low.contains("sign in to view"))
        && !low.contains("og:description")
        && !low.contains("articlebody")
    {
        return LinkedInFetchResult::Blocked {
            reason: "authwall/login".to_string(),
        };
    }
    LinkedInFetchResult::Html(html)
}

/// Détecte les annonces d'agences de placement américaines (`W2`, `C2C`, `USC`, `GC`, `1099`,
/// `H1B`, `OPT`, `EAD`) sans aucune mention Québec / Montréal / Canada.
pub fn is_us_staffing_agency_post(text: &str) -> bool {
    static RE_US_STAFFING: OnceLock<Regex> = OnceLock::new();
    let re = RE_US_STAFFING.get_or_init(|| {
        Regex::new(r"(?i)\b(?:w2|w-2|c2c|corp[\s\-]+to[\s\-]+corp|1099|usc|u\.s\.?\s*citizen|gc|green\s*card|h1b|h-1b|opt\s*ead|gc\s*ead)\b")
            .expect("regex us staffing")
    });
    let low = neutralize_untrusted_text(text).to_lowercase();
    if !re.is_match(&low) {
        return false;
    }
    let has_qc_or_ca = [
        "montréal",
        "montreal",
        "québec",
        "quebec",
        "canada",
        "canadien",
        "canadian",
        "longueuil",
        "laval",
        "brossard",
        "gatineau",
        "sherbrooke",
        ", qc",
        "(qc)",
    ]
    .iter()
    .any(|k| low.contains(k));
    !has_qc_or_ca
}

/// Vérifie la pertinence métier (TI / cybersécurité / SOC / IAM / logiciel) ET l'ancrage
/// géographique (Québec / Montréal / Canada ou `.ca`/`.qc.ca`) pour tout prospect issu de
/// `/hunt_posts` (`linkedin_post` ou `direct_dork`) ou d'un repli générique (`info@`/`contact@`).
/// Rejette également les annonces d'agences US (`W2`, `C2C`, `USC`, `GC`) sans mention Québec/Canada
/// et les domaines `.com` génériques hors sujet (`soaps.com`).
pub fn validate_direct_dork_lead(
    lead: &ExtractedPostLead,
    extra_homepage_html: Option<&str>,
) -> Result<(), String> {
    let norm_dom = normalize_domain(&lead.domain);
    let mut combined =
        format!("{} {} {}", lead.company, lead.domain, lead.post_excerpt).to_lowercase();
    let mut html_vec = Vec::new();
    if let Some(html) = extra_homepage_html {
        let vis = strip_html_to_visible_text(html).to_lowercase();
        let chars: Vec<char> = vis.chars().collect();
        let head: String = chars.iter().take(3000).collect();
        combined.push(' ');
        combined.push_str(&head);
        if chars.len() > 3000 {
            let tail_start = chars.len().saturating_sub(3000);
            let tail: String = chars[tail_start..].iter().collect();
            combined.push(' ');
            combined.push_str(&tail);
        }
        html_vec.push(html.to_string());
    }

    // 0. Rejet strict des agences de staffing US (`W2`, `C2C`, `USC`, `GC`) sans Québec/Canada
    if is_us_staffing_agency_post(&combined) {
        return Err(format!(
            "annonce agence US (W2/C2C/USC/GC) sans ancrage Québec/Canada : {}",
            norm_dom
        ));
    }

    let is_direct_dork = lead.source == "direct_dork";
    let is_linkedin_post = lead.source == "linkedin_post";
    let is_generic = is_generic_fallback_email(&lead.email);
    if !is_direct_dork && !is_linkedin_post && !is_generic {
        return Ok(());
    }

    // 1. Rejet des sites/domaines génériques hors-sujet (médias, divertissement, commerce local)
    is_company_context_relevant(&combined, &html_vec, "")?;
    const EXTRA_OFF_TOPIC_CUES: &[&str] = &[
        "soaps.com",
        "soap opera",
        "spoilers",
        "tv show",
        "celebrity",
        "entertainment news",
        "horoscope",
        "recipes",
        "cosmetics",
        "fashion",
    ];
    if EXTRA_OFF_TOPIC_CUES
        .iter()
        .any(|bad| combined.contains(bad) || norm_dom.contains(bad))
    {
        return Err(format!(
            "dork hors-sujet (domaine/contenu non technique : {})",
            norm_dom
        ));
    }

    // 2. Exige un signal explicite TI, cybersécurité, logiciel ou service technique professionnel
    const TECH_SERVICE_CUES: &[&str] = &[
        "cybersécurité",
        "cybersecurite",
        "cybersecurity",
        "sécurité informatique",
        "information security",
        "infosec",
        "services ti",
        "soutien ti",
        "informatique",
        "solutions ti",
        "sécurité ti",
        "it security",
        "it services",
        "managed it",
        "managed security",
        "mssp",
        "msp",
        "soc ",
        " soc",
        "siem",
        "mdr",
        "iam",
        "active directory",
        "entra id",
        "microsoft 365",
        "cloud",
        "infonuagique",
        "azure",
        "aws",
        "logiciel",
        "software",
        "saas",
        "devops",
        "devsecops",
        "réseau",
        "reseau",
        "network",
        "infrastructure",
        "système",
        "system",
        "ingénierie",
        "ingenierie",
        "engineering",
        "automatisation",
        "automation",
        "technolog",
        "data center",
        "centre de données",
        "télécom",
        "telecom",
    ];
    let has_tech_context = TECH_SERVICE_CUES.iter().any(|kw| combined.contains(kw));
    if !has_tech_context {
        return Err(format!(
            "dork hors-sujet : aucun lien TI/cybersécurité/technique confirmé pour {}",
            norm_dom
        ));
    }

    // 3. Vérification géographique Québec / Montréal / Canada
    const QUEBEC_CUES: &[&str] = &[
        "montréal",
        "montreal",
        "québec",
        "quebec",
        "longueuil",
        "laval",
        "brossard",
        "gatineau",
        "sherbrooke",
        "trois-rivières",
        "trois-rivieres",
        "lévis",
        "levis",
        "saguenay",
        "terrebonne",
        "repentigny",
        "saint-laurent",
        "boucherville",
        "pointe-claire",
        "rive-sud",
        "rive-nord",
        ", qc",
        " qc ",
        "(qc)",
        "qc,",
        "qc h",
        "qc g",
        "qc j",
        "(514)",
        "514-",
        "(438)",
        "438-",
        "(450)",
        "450-",
        "(418)",
        "418-",
        "(581)",
        "581-",
        "(819)",
        "819-",
    ];
    let is_qc_domain = norm_dom.ends_with(".qc.ca") || norm_dom.ends_with(".quebec");
    let is_ca_domain = norm_dom.ends_with(".ca");
    let has_quebec_cue = is_qc_domain || QUEBEC_CUES.iter().any(|c| combined.contains(c));
    let has_canada_cue = has_quebec_cue
        || combined.contains("canada")
        || combined.contains("canadien")
        || combined.contains("canadian");

    // Règle stricte : interdire `info@`/`contact@` sur un domaine `.com` (non `.ca`/`.qc.ca`)
    // sans contexte québécois explicite
    if is_generic && !is_ca_domain && !is_qc_domain && !has_quebec_cue {
        return Err(format!(
            "repli générique ({}) refusé sur domaine non-.ca sans ancrage québécois explicite",
            lead.email
        ));
    }

    // Pour tout dork direct, exige une présence confirmée au Québec/Montréal/Canada
    // (ou domaine `.ca` avec contexte québécois/canadien ou PME TI `.ca` identifiée)
    if !has_canada_cue && !(is_ca_domain && has_tech_context) {
        return Err(format!(
            "dork hors-Québec/Canada : aucune présence au Québec/Canada confirmée pour {}",
            norm_dom
        ));
    }

    Ok(())
}

/// Extrait le meilleur courriel public d'un extrait de post de recrutement ou d'offre directe
/// en normalisant les obfucations courantes (`[at]`, `(at)`, `chez`), en appliquant la liste noire
/// complète (`security@`, `noreply@`, `admin@`, `divulgation@`, etc.) et en autorisant les adresses
/// nominatives (`prenom.nom@entreprise.ca`) lorsqu'une intention d'embauche claire est présente.
pub fn extract_recruiter_lead_from_search_hit(
    hit: &SearchHit,
) -> Result<ExtractedPostLead, &'static str> {
    static RE_MAIL: OnceLock<Regex> = OnceLock::new();
    let re_mail = RE_MAIL.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+)\b")
            .expect("regex post mail")
    });

    let clean_title = neutralize_untrusted_text(&hit.title);
    let clean_snippet = neutralize_untrusted_text(&hit.snippet);
    let combined = format!("{} — {}", clean_title, clean_snippet);
    let normalized_for_mail = normalize_obfuscated_emails(&combined);

    let mut raw_emails = Vec::new();
    for cap in re_mail.captures_iter(&normalized_for_mail) {
        if let Some(m) = cap.get(1) {
            raw_emails.push(m.as_str().to_string());
        }
    }
    if raw_emails.is_empty() {
        return Err("no_email_in_snippet");
    }

    // Filtre strictement contre la liste noire (`validate_email_address`)
    let mut valid_candidates: Vec<(i32, String, String)> = Vec::new();
    for raw in raw_emails {
        let Ok((email, domain)) = validate_email_address(&raw) else {
            continue;
        };
        if matches!(domain.as_str(), "example.com" | "example.ca" | "domain.com") {
            continue;
        }
        let mut score = if is_free_webmail_domain(&domain) {
            20
        } else {
            80
        };
        if is_strict_hr_email(&email) {
            score += 20;
        } else if !is_generic_fallback_email(&email) {
            // Courriel nominatif direct d'un recruteur sur une annonce
            score += 15;
        }
        valid_candidates.push((score, email, domain));
    }

    if valid_candidates.is_empty() {
        return Err("blocked_email");
    }

    if !has_clear_hiring_intent(&combined) {
        return Err("no_hiring_intent");
    }

    valid_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let (_score, email, domain) = valid_candidates.remove(0);

    let recruiter_name = extract_recruiter_name(&clean_title, &hit.url, &email);
    let company = if is_free_webmail_domain(&domain) {
        clean_title
            .split(['|', '-', '—', ':'])
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Entreprise (annonce LinkedIn)")
            .chars()
            .take(50)
            .collect()
    } else {
        company_name_from_domain(&domain)
    };

    let lang = detect_page_language(
        &[format!("<html><body>{}</body></html>", combined)],
        std::slice::from_ref(&hit.url),
        &domain,
    );
    let source = if is_linkedin_post_url(&hit.url) {
        "linkedin_post".to_string()
    } else {
        "direct_dork".to_string()
    };

    let mut excerpt: String = combined.chars().take(320).collect();
    if combined.chars().count() > 320 {
        excerpt.push('…');
    }

    Ok(ExtractedPostLead {
        company,
        domain,
        email,
        recruiter_name,
        language: lang,
        source,
        source_url: hit.url.clone(),
        post_excerpt: excerpt,
    })
}

/// Génère 2 à 3 variantes de requêtes de recherche ciblées (LinkedIn posts + dorks directs FR/EN)
/// via `ollama_client` (`qwen4-agent:stable` + repli local ROG), complétant les requêtes socles.
async fn build_post_hunt_queries(sector_hint: Option<&str>) -> Vec<String> {
    let mut queries = vec![
        "site:linkedin.com/posts \"@\" (\"Montréal\" OR \"Québec\") (\"cybersécurité\" OR \"cybersecurity\" OR \"SOC\" OR \"analyste\")".to_string(),
        "site:linkedin.com/posts (\"cybersécurité\" OR \"cybersecurity\" OR \"SOC\") (\"Montréal\" OR \"Québec\") (\"@\" OR \".ca\" OR \".com\") (\"CV\" OR \"resume\" OR \"recrute\" OR \"hiring\")".to_string(),
        "site:linkedin.com/posts (\"recrute\" OR \"embauche\" OR \"hiring\") (\"cybersécurité\" OR \"IAM\" OR \"analyste sécurité\" OR \"SOC\") (\"Montréal\" OR \"Québec\" OR \"Canada\") \"@\"".to_string(),
        "(site:.ca OR site:.qc.ca) (\"rh@\" OR \"recrutement@\" OR \"carrieres@\" OR \"talent@\" OR \"cv@\") (\"cybersécurité\" OR \"sécurité informatique\" OR \"services TI\") (\"Montréal\" OR \"Québec\")".to_string(),
        "(site:.ca OR site:.qc.ca) (\"rh@\" OR \"recrutement@\" OR \"careers@\" OR \"talent@\") (\"cybersecurity\" OR \"SOC\" OR \"IAM\" OR \"IT security\") (\"Montreal\" OR \"Quebec\")".to_string(),
    ];

    let sector_line = sector_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Cybersécurité, SOC, IAM et sécurité TI (Montréal / Québec / Canada remote)");

    let sys_prompt = "Tu génères des requêtes de recherche web concises (dorks) pour trouver des \
        publications LinkedIn publiques (`site:linkedin.com/posts`) ou des pages d'offres de PME \
        québécoises où un recruteur publie directement une adresse courriel pour recevoir des CV \
        en cybersécurité / SOC / IAM / TI à Montréal, au Québec ou en télétravail au Canada. \
        Réponds UNIQUEMENT en JSON valide : {\"queries\":[\"requete 1\",\"requete 2\"]}.";

    let user_prompt = format!(
        "Secteur / focus : {}\nPropose exactement 2 variantes originales (1 FR, 1 EN) différentes des requêtes de base, courtes et efficaces pour SearXNG/Brave.",
        sector_line
    );

    let cfg = OllamaConfig::from_env();
    let opts = ChatRequestOptions::structured_reasoning(cfg.num_ctx, ThinkLevel::Off);
    let messages = vec![
        json!({ "role": "system", "content": sys_prompt }),
        json!({ "role": "user", "content": user_prompt }),
    ];

    if let Ok(resp) = ollama_client::chat_with_fallback(&cfg, &messages, &opts).await
        && let Some(json_slice) = strip_thinking_and_extract_json(&resp.content)
        && let Ok(batch) = serde_json::from_str::<LlmQueryBatch>(json_slice)
    {
        for q in batch.queries.into_iter().take(2) {
            let trimmed = q.trim();
            if trimmed.len() >= 15
                && trimmed.len() <= 240
                && !queries.iter().any(|ex| ex.eq_ignore_ascii_case(trimmed))
            {
                queries.push(trimmed.to_string());
            }
        }
    }

    queries
}

/// Chasse dédiée aux publications LinkedIn publiques et dorks directs (`/hunt_posts [N]`),
/// pilotée par le backend multi-sources (`SearXNG` -> `Brave` -> `DDG+Bing`) et `qwen4-agent:stable`.
pub async fn run_posts_hunt_batch(
    workspace_dir: &Path,
    sector_hint: Option<&str>,
    existing_domains: &HashSet<String>,
    existing_emails: &HashSet<String>,
    target_ready_count: usize,
) -> HuntReport {
    let target = target_ready_count.clamp(1, 12);
    let sector_label = sector_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Posts LinkedIn & Dorks directs (Montréal / Québec)")
        .to_string();

    let _ = load_search_backend_config(workspace_dir);
    let queries = build_post_hunt_queries(sector_hint).await;
    let client = build_safe_http_client().ok();
    let linkedin_meta_client = build_linkedin_meta_http_client().ok();

    let mut report = HuntReport {
        sector: sector_label.clone(),
        analyzed: 0,
        ready: Vec::new(),
        portal_only: Vec::new(),
        skipped: Vec::new(),
        search_backend: String::new(),
        raw_search_hits: 0,
        search_status_notes: Vec::new(),
        filter_stats: HuntFilterStats::default(),
    };

    let mut seen_domains = existing_domains.clone();
    let mut seen_emails = existing_emails.clone();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut backends_seen: Vec<String> = Vec::new();
    let mut linkedin_get_blocked = false;

    for query in queries {
        if report.ready.len() >= target {
            break;
        }
        // `time_range=month` sur SearXNG pour écarter les posts LinkedIn / annonces périmés
        let outcome =
            search_web_multi_source_with_time_range(workspace_dir, &query, 15, Some("month")).await;
        if !outcome.backend_used.is_empty() && !backends_seen.contains(&outcome.backend_used) {
            backends_seen.push(outcome.backend_used.clone());
        }
        for note in outcome.status_notes {
            if report.search_status_notes.len() < 8 && !report.search_status_notes.contains(&note) {
                report.search_status_notes.push(note);
            }
        }
        report.raw_search_hits += outcome.hits.len();

        for mut hit in outcome.hits {
            if report.ready.len() >= target {
                break;
            }
            if !seen_urls.insert(hit.url.clone()) {
                continue;
            }
            report.analyzed += 1;

            // Tente d'abord l'extraction directement sur titre + extrait (rapide et résistant aux login walls)
            let mut extracted = extract_recruiter_lead_from_search_hit(&hit);

            // Si aucun courriel dans l'extrait :
            // - Pour un post LinkedIn mentionnant un recrutement : 1 GET SSRF-safe court (6s, sans
            //   redirection login) tant que LinkedIn n'a pas renvoyé 999/403/authwall dans cette session
            // - Pour les autres pages publiques : lecture publique SSRF-safe standard
            if matches!(extracted, Err("no_email_in_snippet")) {
                let combined_preview = format!("{} {}", hit.title, hit.snippet);
                if is_linkedin_post_url(&hit.url) {
                    if !linkedin_get_blocked
                        && has_linkedin_recruitment_cue(&combined_preview)
                        && let Some(ref li_client) = linkedin_meta_client
                    {
                        match fetch_linkedin_public_post_once_ssrf_safe(li_client, &hit.url).await {
                            LinkedInFetchResult::Html(html) => {
                                let (meta_author, untrusted_meta) =
                                    extract_linkedin_public_post_metadata(&html);
                                if !meta_author.is_empty() && !hit.title.contains(&meta_author) {
                                    hit.title =
                                        format!("{} on LinkedIn: {}", meta_author, hit.title);
                                }
                                if !untrusted_meta.is_empty() {
                                    let clean_meta = untrusted_meta
                                        .replace("<untrusted_external_data>", "")
                                        .replace("</untrusted_external_data>", "");
                                    hit.snippet = format!("{} {}", hit.snippet, clean_meta.trim());
                                    extracted = extract_recruiter_lead_from_search_hit(&hit);
                                }
                            }
                            LinkedInFetchResult::Blocked { reason } => {
                                linkedin_get_blocked = true;
                                let note = format!(
                                    "LinkedIn GET bloqué ({}) — lecture directe ignorée pour le reste de la session",
                                    reason
                                );
                                if !report.search_status_notes.contains(&note) {
                                    report.search_status_notes.push(note);
                                }
                            }
                            LinkedInFetchResult::Failed => {}
                        }
                    }
                } else if let Some(ref http_c) = client
                    && let Ok((_final_url, html)) =
                        fetch_public_page_ssrf_safe(http_c, &hit.url).await
                {
                    let vis = strip_html_to_visible_text(&html);
                    let low_vis = vis.to_lowercase();
                    if !low_vis.contains("authwall") && !low_vis.contains("sign in to view") {
                        let extra: String = vis.chars().take(1800).collect();
                        hit.snippet = format!("{} {}", hit.snippet, extra);
                        extracted = extract_recruiter_lead_from_search_hit(&hit);
                    }
                }
            }

            let lead = match extracted {
                Ok(l) => l,
                Err("no_email_in_snippet") => {
                    report.filter_stats.no_email_in_snippet += 1;
                    continue;
                }
                Err("no_hiring_intent") => {
                    report.filter_stats.no_hiring_intent += 1;
                    continue;
                }
                Err("blocked_email") => {
                    report.filter_stats.blocked_email += 1;
                    continue;
                }
                Err(_) => continue,
            };

            // Contrôle strict métier (TI/cybersécurité/SOC/IAM) + Québec/Canada + rejet agences US W2/C2C
            // appliqué aux posts LinkedIn, aux dorks directs et aux replis génériques
            let mut gate_res = validate_direct_dork_lead(&lead, None);
            if gate_res.is_err()
                && lead.source != "linkedin_post"
                && let Some(ref http_c) = client
                && let Ok((_u, home_html)) =
                    fetch_public_page_ssrf_safe(http_c, &format!("https://{}/", lead.domain)).await
            {
                gate_res = validate_direct_dork_lead(&lead, Some(&home_html));
            }
            if let Err(reason) = gate_res {
                report.filter_stats.off_topic_or_geo += 1;
                report.skipped.push((lead.domain, reason));
                continue;
            }

            if seen_emails.contains(&lead.email) || seen_domains.contains(&lead.domain) {
                report.filter_stats.duplicate += 1;
                continue;
            }

            let mx_hosts = match verify_domain_mx(&lead.domain).await {
                Ok(h) => h,
                Err(e) => {
                    report.filter_stats.invalid_mx += 1;
                    report.skipped.push((lead.domain, e));
                    continue;
                }
            };

            seen_emails.insert(lead.email.clone());
            seen_domains.insert(lead.domain.clone());

            report.ready.push(DiscoveredProspect {
                company: lead.company,
                domain: lead.domain,
                email_is_generic_fallback: is_generic_fallback_email(&lead.email),
                email: lead.email,
                sector: sector_label.clone(),
                language: lead.language,
                source: lead.source,
                mx_hosts,
                careers_url: String::new(),
                company_context: lead.post_excerpt.clone(),
                recruiter_name: lead.recruiter_name,
                source_url: lead.source_url,
                post_excerpt: lead.post_excerpt,
            });
        }
    }

    report.search_backend = if backends_seen.is_empty() {
        "aucun".to_string()
    } else {
        backends_seen.join(" / ")
    };
    report
}

/// Construit les requêtes SearXNG ciblées pour trouver un **courriel direct de recruteur,
/// RH ou gestionnaire TI** chez un employeur précis issu de `job_agent/memoire/jobs.db`.
pub fn build_job_company_email_queries(lead: &agent_common::TopJobLead) -> Vec<String> {
    let comp = lead.company.trim().replace('"', "");
    vec![
        format!(
            "\"{}\" (\"rh@\" OR \"recrutement@\" OR \"hr@\" OR \"talent@\" OR \"careers@\" OR \"carrieres@\") (\"Montréal\" OR \"Québec\" OR \"Canada\")",
            comp
        ),
        format!(
            "site:linkedin.com/posts \"{}\" \"@\" (\"recrute\" OR \"hiring\" OR \"CV\" OR \"resume\" OR \"cybersécurité\" OR \"cybersecurity\" OR \"TI\" OR \"IT\")",
            comp
        ),
    ]
}

/// Chasse dédiée `/hunt_from_jobs [N]` : consomme en lecture seule les entreprises des meilleures
/// offres scorées par `job_agent` et utilise SearXNG pour chasser UNIQUEMENT un courriel direct
/// de recruteur, RH ou gestionnaire TI chez ces employeurs précis (enrichi avec le poste exact
/// déjà trouvé par `job_agent` ; zéro soumission ATS).
pub async fn run_hunt_from_jobs_batch(
    workspace_dir: &Path,
    job_leads: &[agent_common::TopJobLead],
    existing_domains: &HashSet<String>,
    existing_emails: &HashSet<String>,
    target_ready_count: usize,
) -> HuntReport {
    let target = target_ready_count.clamp(1, 10);
    let mut report = HuntReport {
        sector: "Entreprises issues des meilleures offres job_agent".to_string(),
        analyzed: 0,
        ready: Vec::new(),
        portal_only: Vec::new(),
        skipped: Vec::new(),
        search_backend: String::new(),
        raw_search_hits: 0,
        search_status_notes: Vec::new(),
        filter_stats: HuntFilterStats::default(),
    };

    let _ = load_search_backend_config(workspace_dir);
    let mut seen_domains = existing_domains.clone();
    let mut seen_emails = existing_emails.clone();
    let mut backends_seen: Vec<String> = Vec::new();
    let client = build_safe_http_client().ok();

    for job in job_leads {
        if report.ready.len() >= target {
            break;
        }
        let queries = build_job_company_email_queries(job);
        let mut found_for_company = false;

        for query in queries {
            if found_for_company || report.ready.len() >= target {
                break;
            }
            let outcome =
                search_web_multi_source_with_time_range(workspace_dir, &query, 10, Some("month"))
                    .await;
            if !outcome.backend_used.is_empty() && !backends_seen.contains(&outcome.backend_used) {
                backends_seen.push(outcome.backend_used.clone());
            }
            for note in outcome.status_notes {
                if report.search_status_notes.len() < 8
                    && !report.search_status_notes.contains(&note)
                {
                    report.search_status_notes.push(note);
                }
            }
            report.raw_search_hits += outcome.hits.len();

            for mut hit in outcome.hits {
                if found_for_company || report.ready.len() >= target {
                    break;
                }
                report.analyzed += 1;

                // Enrichit le contexte de l'extrait avec le poste exact trouvé par job_agent
                let combined_raw = format!(
                    "{} — {} (Offre job_agent : {} @ {})",
                    hit.title, hit.snippet, job.title, job.company
                );
                let normalized_for_mail = normalize_obfuscated_emails(&combined_raw);

                static RE_JOB_MAIL: OnceLock<Regex> = OnceLock::new();
                let re_mail = RE_JOB_MAIL.get_or_init(|| {
                    Regex::new(r"(?i)\b([a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+)\b")
                        .expect("regex job company mail")
                });

                let mut raw_emails: Vec<String> = re_mail
                    .captures_iter(&normalized_for_mail)
                    .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
                    .collect();

                if raw_emails.is_empty()
                    && !is_linkedin_post_url(&hit.url)
                    && let Some(ref http_c) = client
                    && let Ok((_final_u, html)) =
                        fetch_public_page_ssrf_safe(http_c, &hit.url).await
                {
                    let vis = strip_html_to_visible_text(&html);
                    let norm_vis = normalize_obfuscated_emails(&vis);
                    for cap in re_mail.captures_iter(&norm_vis) {
                        if let Some(m) = cap.get(1) {
                            raw_emails.push(m.as_str().to_string());
                        }
                    }
                    if !vis.is_empty() {
                        hit.snippet = vis.chars().take(260).collect();
                    }
                }

                if raw_emails.is_empty() {
                    report.filter_stats.no_email_in_snippet += 1;
                    continue;
                }
                if is_us_staffing_agency_post(&combined_raw) {
                    report.filter_stats.off_topic_or_geo += 1;
                    continue;
                }

                // Retient le meilleur courriel RH / recruteur / gestionnaire TI non bloqué
                let mut best_cand: Option<(i32, String, String)> = None;
                for raw in raw_emails {
                    let Ok((email, domain)) = validate_email_address(&raw) else {
                        continue;
                    };
                    if is_free_webmail_domain(&domain) || is_generic_fallback_email(&email) {
                        continue;
                    }
                    let score = if is_strict_hr_email(&email) { 100 } else { 85 };
                    if best_cand
                        .as_ref()
                        .is_none_or(|(best_s, _, _)| score > *best_s)
                    {
                        best_cand = Some((score, email, domain));
                    }
                }

                let Some((_sc, email, domain)) = best_cand else {
                    report.filter_stats.blocked_email += 1;
                    continue;
                };

                if seen_emails.contains(&email) || seen_domains.contains(&domain) {
                    report.filter_stats.duplicate += 1;
                    continue;
                }

                let mx_hosts = match verify_domain_mx(&domain).await {
                    Ok(h) => h,
                    Err(e) => {
                        report.filter_stats.invalid_mx += 1;
                        report.skipped.push((domain, e));
                        continue;
                    }
                };

                let recruiter_name = extract_recruiter_name(&hit.title, &hit.url, &email);
                let lang = detect_page_language(
                    &[format!(
                        "<html><body>{} {} {}</body></html>",
                        job.title, job.location, hit.snippet
                    )],
                    std::slice::from_ref(&hit.url),
                    &domain,
                );
                let excerpt = format!(
                    "Offre job_agent (#{} — {}/100) : {} ({}) | {}",
                    job.row_id,
                    job.score,
                    job.title,
                    job.location,
                    hit.snippet.chars().take(180).collect::<String>()
                );

                seen_emails.insert(email.clone());
                seen_domains.insert(domain.clone());
                found_for_company = true;

                report.ready.push(DiscoveredProspect {
                    company: job.company.clone(),
                    domain,
                    email_is_generic_fallback: false,
                    email,
                    sector: format!("Offre job_agent : {}", job.title),
                    language: lang,
                    source: "job_agent_company".to_string(),
                    mx_hosts,
                    careers_url: job.url.clone(),
                    company_context: excerpt.clone(),
                    recruiter_name,
                    source_url: hit.url,
                    post_excerpt: excerpt,
                });
            }
        }
    }

    report.search_backend = if backends_seen.is_empty() {
        "aucun".to_string()
    } else {
        backends_seen.join(" / ")
    };
    report
}

/// Prospection assistée `/discover <mots_cles>` : interroge le backend multi-sources
/// (`SearXNG` -> `Brave` -> `DDG+Bing`), extrait les posts LinkedIn directs OU les sites officiels
/// d'entreprises, effectue la fouille SSRF-safe + MX et retourne un `HuntReport` avec télémétrie.
pub async fn discover_prospects(
    workspace_dir: &Path,
    keywords: &str,
    existing_domains: &HashSet<String>,
    existing_emails: &HashSet<String>,
    max_results: usize,
) -> Result<HuntReport, String> {
    let q = keywords.trim();
    if q.is_empty() {
        return Err("Usage : /discover <mots_cles> (ex. /discover MSSP SOC Montreal)".to_string());
    }

    let queries = [
        format!("{} carrieres OR careers OR recrutement", q),
        format!("{} quebec OR montreal", q),
    ];

    let mut report = HuntReport {
        sector: q.to_string(),
        analyzed: 0,
        ready: Vec::new(),
        portal_only: Vec::new(),
        skipped: Vec::new(),
        search_backend: String::new(),
        raw_search_hits: 0,
        search_status_notes: Vec::new(),
        filter_stats: HuntFilterStats::default(),
    };

    let mut candidate_domains: Vec<String> = Vec::new();
    let mut seen_domains: HashSet<String> = existing_domains.clone();
    let mut seen_emails: HashSet<String> = existing_emails.clone();
    let mut backends_seen: Vec<String> = Vec::new();

    for query in queries {
        let outcome = search_web_multi_source(workspace_dir, &query, 15).await;
        if !outcome.backend_used.is_empty() && !backends_seen.contains(&outcome.backend_used) {
            backends_seen.push(outcome.backend_used);
        }
        for note in outcome.status_notes {
            if report.search_status_notes.len() < 8 && !report.search_status_notes.contains(&note) {
                report.search_status_notes.push(note);
            }
        }
        report.raw_search_hits += outcome.hits.len();

        for hit in outcome.hits {
            // Si le résultat est un post LinkedIn avec courriel direct, on l'exploite aussitôt
            if is_linkedin_post_url(&hit.url)
                && let Ok(lead) = extract_recruiter_lead_from_search_hit(&hit)
                && !seen_emails.contains(&lead.email)
                && !seen_domains.contains(&lead.domain)
                && let Ok(mx_hosts) = verify_domain_mx(&lead.domain).await
            {
                seen_emails.insert(lead.email.clone());
                seen_domains.insert(lead.domain.clone());
                report.analyzed += 1;
                report.ready.push(DiscoveredProspect {
                    company: lead.company,
                    domain: lead.domain,
                    email_is_generic_fallback: is_generic_fallback_email(&lead.email),
                    email: lead.email,
                    sector: q.to_string(),
                    language: lead.language,
                    source: lead.source,
                    mx_hosts,
                    careers_url: String::new(),
                    company_context: lead.post_excerpt.clone(),
                    recruiter_name: lead.recruiter_name,
                    source_url: lead.source_url,
                    post_excerpt: lead.post_excerpt,
                });
                continue;
            }

            if let Ok(parsed) = Url::parse(&hit.url)
                && let Some(host) = parsed.host_str()
            {
                let dom = normalize_domain(host);
                if !dom.is_empty()
                    && is_host_ssrf_safe(&dom)
                    && !is_ignored_discovery_domain(&dom)
                    && seen_domains.insert(dom.clone())
                {
                    candidate_domains.push(dom);
                }
            }
        }
        if candidate_domains.len() >= 15 || report.ready.len() >= max_results {
            break;
        }
    }

    for dom in candidate_domains {
        if report.ready.len() >= max_results {
            break;
        }
        report.analyzed += 1;
        match inspect_company_domain(&dom, None, q, &format!("discover:{}", q)).await {
            DomainInspectionOutcome::ReadyEmail(p) => {
                if seen_emails.insert(p.email.clone()) {
                    report.ready.push(p);
                } else {
                    report.filter_stats.duplicate += 1;
                }
            }
            DomainInspectionOutcome::PortalOnly(p) => report.portal_only.push(p),
            DomainInspectionOutcome::Skipped { domain, reason } => {
                report.skipped.push((domain, reason));
            }
        }
    }

    report.search_backend = if backends_seen.is_empty() {
        "aucun".to_string()
    } else {
        backends_seen.join(" / ")
    };

    Ok(report)
}

fn strip_thinking_and_extract_json(raw: &str) -> Option<&str> {
    let cleaned = if let Some(idx) = raw.find("</think>") {
        raw[idx + "</think>".len()..].trim()
    } else {
        raw.trim()
    };
    let start = cleaned.find('{')?;
    let end = cleaned.rfind('}')?;
    if end > start {
        Some(&cleaned[start..=end])
    } else {
        None
    }
}

/// Entreprises québécoises/montréalaises de référence en repli si le LLM propose trop peu de cibles.
fn fallback_sector_seeds(sector: &str) -> Vec<(&'static str, &'static str)> {
    let s = sector.to_lowercase();
    if s.contains("mssp") || s.contains("cybersécurité") || s.contains("cybersecurite") {
        vec![
            ("GoSecure", "gosecure.net"),
            ("In Fidem", "infidem.ca"),
            ("Vumetric", "vumetric.com"),
            ("StreamScan", "streamscan.ai"),
            ("Flare", "flare.io"),
            ("Okio", "okio.com"),
            ("Terranova Security", "terranovasecurity.com"),
            ("Kepler", "kepler.ca"),
            ("SecurIT360", "securit360.com"),
            ("Eos Cyber", "eoscyber.com"),
        ]
    } else if s.contains("saas") || s.contains("tech") {
        vec![
            ("Coveo", "coveo.com"),
            ("Lightspeed", "lightspeedhq.com"),
            ("Hopper", "hopper.com"),
            ("ShareGate", "sharegate.com"),
            ("Workleap", "workleap.com"),
            ("Dialogue", "dialogue.co"),
            ("Agendrix", "agendrix.com"),
            ("Korem", "korem.com"),
        ]
    } else if s.contains("aviation") || s.contains("aérospatiale") {
        vec![
            ("CAE", "cae.com"),
            ("Air Transat", "transat.com"),
            ("Air Canada", "aircanada.com"),
            ("Bombardier", "bombardier.com"),
            ("Héroux-Devtek", "herouxdevtek.com"),
            ("Aéroports de Montréal", "admtl.com"),
        ]
    } else if s.contains("finance") || s.contains("banque") || s.contains("assurance") {
        vec![
            ("Desjardins", "desjardins.com"),
            ("Banque Nationale", "bnc.ca"),
            ("Beneva", "beneva.ca"),
            ("iA Groupe financier", "ia.ca"),
            ("CDPQ", "cdpq.com"),
            ("Intact", "intactfc.com"),
        ]
    } else if s.contains("télécom") || s.contains("réseaux") {
        vec![
            ("Vidéotron", "videotron.com"),
            ("Cogeco", "cogeco.com"),
            ("EBOX", "ebox.ca"),
            ("Fibrenoire", "fibrenoire.ca"),
            ("B2B2C", "b2b2c.com"),
            ("Sogetel", "sogetel.com"),
        ]
    } else if s.contains("conseil") || s.contains("intégrateur") {
        vec![
            ("CGI", "cgi.com"),
            ("Cofomo", "cofomo.com"),
            ("Levio", "levio.ca"),
            ("Talan", "talan.com"),
            ("Nexapp", "nexapp.io"),
            ("Vooban", "vooban.com"),
            ("R3D", "r3d.com"),
            ("Micro Logic", "micrologic.ca"),
        ]
    } else if s.contains("public") || s.contains("santé") {
        vec![
            ("STM", "stm.info"),
            ("Ville de Montréal", "montreal.ca"),
            ("Loto-Québec", "lotoquebec.com"),
            ("SAQ", "saq.com"),
            ("CHUM", "chumontreal.qc.ca"),
            ("EXO", "exo.quebec"),
        ]
    } else {
        vec![
            ("Hydro-Québec", "hydroquebec.com"),
            ("Énergir", "energir.com"),
            ("CN", "cn.ca"),
            ("Stantec", "stantec.com"),
            ("WSP", "wsp.com"),
            ("Boralex", "boralex.com"),
        ]
    }
}

/// Demande à `ollama_client` (RX 7900 XT `qwen4-agent:stable` + repli local ROG) un lot
/// d'entreprises réelles situées à Montréal / au Québec dans `sector`, puis filtre tout
/// domaine déjà connu dans `spontaneous.db`.
pub async fn propose_sector_companies_via_llm(
    sector: &str,
    existing_domains: &HashSet<String>,
    desired_candidates: usize,
) -> Vec<(String, String)> {
    let mut existing_sample: Vec<&String> = existing_domains.iter().take(40).collect();
    existing_sample.sort();
    let exclude_list = if existing_sample.is_empty() {
        "(aucun)".to_string()
    } else {
        existing_sample
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let sys_prompt = "Tu es un assistant de recherche d'entreprises strictement ancrées à Montréal et au Québec. \
        Propose UNIQUEMENT des entreprises RÉELLES ayant leur siège social ou un bureau physique confirmé à \
        Montréal ou au Québec (Longueuil, Laval, Québec, Brossard, Gatineau, Sherbrooke, etc.) et susceptibles \
        de recruter en cybersécurité, SOC, IAM ou administration TI. \
        PRIORISE les PME TI, MSSP, firmes-conseil TI et entreprises technologiques établies au Québec \
        (souvent joignables directement par courriel RH). \
        INTERDICTION ABSOLUE de proposer des startups SaaS uniquement américaines (San Francisco, New York, Austin, etc.) \
        ou hors-Québec sans bureau établi au Québec, ainsi que tout site d'annonces d'emploi (LinkedIn, Indeed, Jobillico). \
        Réponds UNIQUEMENT en JSON valide : {\"companies\":[{\"name\":\"Nom\",\"domain\":\"exemple.ca\"}]}.";

    let user_prompt = format!(
        "Secteur ciblé : {sector}\n\
         Zone géographique OBLIGATOIRE : Montréal et Québec (Canada) uniquement — zéro entreprise uniquement US.\n\
         Nombre d'entreprises souhaité : {desired_candidates}\n\
         Domaines déjà dans la base (À EXCLURE IMPÉRATIVEMENT) : {exclude_list}\n\n\
         Retourne uniquement le JSON {{\"companies\":[{{\"name\":\"...\",\"domain\":\"...\"}}]}}."
    );

    let cfg = OllamaConfig::from_env();
    let opts = ChatRequestOptions::structured_reasoning(cfg.num_ctx, ThinkLevel::Off);
    let messages = vec![
        json!({ "role": "system", "content": sys_prompt }),
        json!({ "role": "user", "content": user_prompt }),
    ];

    let mut results: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = existing_domains.clone();

    if let Ok(resp) = ollama_client::chat_with_fallback(&cfg, &messages, &opts).await
        && let Some(json_slice) = strip_thinking_and_extract_json(&resp.content)
        && let Ok(batch) = serde_json::from_str::<LlmCompanyBatch>(json_slice)
    {
        for item in batch.companies {
            let dom = normalize_domain(&item.domain);
            let name = item.name.trim().to_string();
            if name.is_empty()
                || dom.is_empty()
                || !is_host_ssrf_safe(&dom)
                || is_ignored_discovery_domain(&dom)
            {
                continue;
            }
            if seen.insert(dom.clone()) {
                results.push((name, dom));
            }
        }
    }

    if results.len() < desired_candidates {
        for (name, dom_raw) in fallback_sector_seeds(sector) {
            let dom = normalize_domain(dom_raw);
            if seen.insert(dom.clone()) {
                results.push((name.to_string(), dom));
            }
            if results.len() >= desired_candidates {
                break;
            }
        }
    }

    results
}

/// Lance une fournée de chasse autonome (`/hunt`) sur `sector` :
/// 1. Chasse aux publications LinkedIn publiques & dorks directs (courriels recruteurs actifs)
/// 2. Complément via génération LLM de cibles Montréal/Québec -> fouille web SSRF-safe ->
///    pertinence métier & géographique -> MX -> FR/EN.
pub async fn run_autonomous_hunt_batch(
    workspace_dir: &Path,
    sector: &str,
    existing_domains: &HashSet<String>,
    existing_emails: &HashSet<String>,
    target_ready_count: usize,
) -> Result<HuntReport, String> {
    let target = target_ready_count.clamp(1, 12);

    // Phase 1 : chasse aux posts LinkedIn publics + dorks directs pour le secteur
    let mut report = run_posts_hunt_batch(
        workspace_dir,
        Some(sector),
        existing_domains,
        existing_emails,
        target,
    )
    .await;
    report.sector = sector.to_string();

    if report.ready.len() >= target {
        return Ok(report);
    }

    // Phase 2 : complément via fouille de domaines québécois/montréalais
    let mut combined_domains = existing_domains.clone();
    let mut combined_emails = existing_emails.clone();
    for p in &report.ready {
        combined_domains.insert(p.domain.clone());
        combined_emails.insert(p.email.clone());
    }

    let remaining = target - report.ready.len();
    let desired_candidates = (remaining * 3).clamp(10, 20);
    let candidates =
        propose_sector_companies_via_llm(sector, &combined_domains, desired_candidates).await;

    for (company, domain) in candidates {
        if report.ready.len() >= target {
            break;
        }
        report.analyzed += 1;
        match inspect_company_domain_with_options(&domain, Some(&company), sector, "hunt", true)
            .await
        {
            DomainInspectionOutcome::ReadyEmail(p) => {
                if combined_emails.insert(p.email.clone()) {
                    combined_domains.insert(p.domain.clone());
                    report.ready.push(p);
                } else {
                    report.filter_stats.duplicate += 1;
                }
            }
            DomainInspectionOutcome::PortalOnly(p) => report.portal_only.push(p),
            DomainInspectionOutcome::Skipped { domain, reason } => {
                if reason.contains("hors-sujet") || reason.contains("hors-Québec") {
                    report.filter_stats.off_topic_or_geo += 1;
                } else if reason.contains("MX") {
                    report.filter_stats.invalid_mx += 1;
                }
                report.skipped.push((domain, reason));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_syntax_validation_and_expanded_blacklist() {
        let (email, dom) = validate_email_address("  RH@NordSecure.CA ").expect("email valide");
        assert_eq!(email, "rh@nordsecure.ca");
        assert_eq!(dom, "nordsecure.ca");
        assert!(is_strict_hr_email(&email));

        // Cas réels observés lors du premier /hunt et liste noire élargie
        assert!(validate_email_address("security+corpsite@soprasteria.com").is_err());
        assert!(validate_email_address("divulgation-responsable@desjardins.com").is_err());
        assert!(validate_email_address("admin@altatec.ca").is_err());
        assert!(validate_email_address("contactme@procurri.com").is_err());
        assert!(validate_email_address("security@nordsecure.ca").is_err());
        assert!(validate_email_address("infosec@nordsecure.ca").is_err());
        assert!(validate_email_address("cert@nordsecure.ca").is_err());
        assert!(validate_email_address("csirt@nordsecure.ca").is_err());
        assert!(validate_email_address("soc@nordsecure.ca").is_err());
        assert!(validate_email_address("vuln@nordsecure.ca").is_err());
        assert!(validate_email_address("bugbounty@nordsecure.ca").is_err());
        assert!(validate_email_address("sales@nordsecure.ca").is_err());
        assert!(validate_email_address("ventes@nordsecure.ca").is_err());
        assert!(validate_email_address("facturation@nordsecure.ca").is_err());
        assert!(validate_email_address("juridique@nordsecure.ca").is_err());
        assert!(validate_email_address("marketing@nordsecure.ca").is_err());
        assert!(validate_email_address("noreply@nordsecure.ca").is_err());
        assert!(validate_email_address("support@nordsecure.ca").is_err());
        assert!(validate_email_address("webmaster@nordsecure.ca").is_err());
        assert!(validate_email_address("privacy@nordsecure.ca").is_err());
        assert!(validate_email_address("user@localhost").is_err());
        assert!(validate_email_address("user@192.168.1.50").is_err());

        // Autorise info@ / contact@ comme repli générique PME (hors ATS)
        let (info_email, _) = validate_email_address("info@nordsecure.ca").unwrap();
        assert!(is_generic_fallback_email(&info_email));
        assert!(!is_strict_hr_email(&info_email));
    }

    #[test]
    fn strict_portal_only_priority_blocks_info_when_ats_exists() {
        let ats = "https://acme.myworkdayjobs.com/careers";
        // info@ avec ATS -> portal_only (None)
        assert_eq!(
            decide_contact_channel(Some("info@acme.ca"), ats).unwrap(),
            None
        );
        // contact@ avec ATS -> portal_only (None)
        assert_eq!(
            decide_contact_channel(Some("contact@acme.ca"), ats).unwrap(),
            None
        );
        // rh@ avec ATS -> autorisé car strictement RH
        assert_eq!(
            decide_contact_channel(Some("rh@acme.ca"), ats)
                .unwrap()
                .as_deref(),
            Some("rh@acme.ca")
        );
        // info@ sans ATS (PME) -> autorisé en repli
        assert_eq!(
            decide_contact_channel(Some("info@pme-cyber.ca"), "")
                .unwrap()
                .as_deref(),
            Some("info@pme-cyber.ca")
        );
    }

    #[test]
    fn relevance_gate_rejects_off_topic_auto_glass_site_and_accepts_cyber_firm() {
        let off_topic_ctx =
            "Alta Tec Windows & Auto Glass — Windshield replacement and auto repair";
        assert!(
            is_company_context_relevant(off_topic_ctx, &[], "MSSP").is_err(),
            "un site de vitres d'auto doit être rejeté"
        );

        let cyber_ctx = "NordSecure — Services gérés SOC et cybersécurité à Montréal";
        assert!(is_company_context_relevant(cyber_ctx, &[], "MSSP").is_ok());
    }

    #[test]
    fn quebec_montreal_geo_gate_accepts_local_firms_and_rejects_us_only_startups() {
        // Startup SaaS uniquement américaine (San Francisco, aucun bureau au Québec) -> rejetée
        let us_html = "<html><head><title>CloudPulse AI</title></head><body>\
            <p>CloudPulse AI builds enterprise SaaS analytics for modern teams.</p>\
            <footer>548 Market St, San Francisco, CA 94104, United States · (415) 555-0142</footer>\
            </body></html>";
        assert!(
            is_quebec_montreal_anchored(
                "cloudpulse.io",
                "CloudPulse AI — SaaS analytics",
                &[us_html.to_string()]
            )
            .is_err(),
            "une startup uniquement américaine doit être écartée par /hunt"
        );

        // Firme TI établie à Montréal / Longueuil (adresse en pied de page) -> acceptée
        let qc_html = "<html><head><title>NordSecure TI</title></head><body>\
            <p>Services gérés de cybersécurité et infrastructure cloud pour PME.</p>\
            <footer>1000 rue Saint-Charles Ouest, Longueuil, QC · (450) 555-0199</footer>\
            </body></html>";
        assert!(
            is_quebec_montreal_anchored(
                "nordsecure.ca",
                "NordSecure TI — Cybersécurité",
                &[qc_html.to_string()]
            )
            .is_ok()
        );

        // Domaine .qc.ca -> accepté d'emblée
        assert!(is_quebec_montreal_anchored("chumontreal.qc.ca", "", &[]).is_ok());
    }

    #[test]
    fn html_entities_numeric_and_named_decode_cleanly_in_company_context() {
        assert_eq!(
            decode_html_entities(
                "Cybers&eacute;curit&eacute; &#8211; Montr&eacute;al &amp; Qu&eacute;bec &#8217;26 &#x2013; TI"
            ),
            "Cybersécurité – Montréal & Québec ’26 – TI"
        );
        let html = "<html><head><title>NordSecure &#8211; Services TI &amp; Cybers&eacute;curit&eacute;</title></head><body><p>SOC Montréal</p></body></html>";
        let ctx = extract_company_context(&[html.to_string()], "NordSecure", "MSSP");
        assert!(
            ctx.contains("NordSecure – Services TI & Cybersécurité"),
            "ctx={}",
            ctx
        );
        assert!(!ctx.contains("&#8211;"));
        assert!(!ctx.contains("&amp;"));
    }

    #[test]
    fn ssrf_guard_and_redirect_follower_block_internal_and_allow_public() {
        let origin = Url::parse("https://domaine.ca/carrieres").unwrap();

        let ok_www = resolve_redirect_target(&origin, "https://www.domaine.ca/carrieres").unwrap();
        assert_eq!(ok_www.as_str(), "https://www.domaine.ca/carrieres");
        let ok_rel = resolve_redirect_target(&origin, "/fr/nous-joindre").unwrap();
        assert_eq!(ok_rel.as_str(), "https://domaine.ca/fr/nous-joindre");

        assert!(resolve_redirect_target(&origin, "http://127.0.0.1:8080/admin").is_err());
        assert!(resolve_redirect_target(&origin, "http://localhost/secret").is_err());
        assert!(resolve_redirect_target(&origin, "http://192.168.1.10/").is_err());
        assert!(resolve_redirect_target(&origin, "http://10.0.0.5/").is_err());
        assert!(
            resolve_redirect_target(&origin, "http://169.254.169.254/latest/meta-data/").is_err()
        );
        assert!(resolve_redirect_target(&origin, "http://metadata.google.internal/").is_err());
        assert!(resolve_redirect_target(&origin, "http://100.64.0.1/").is_err());
        assert!(resolve_redirect_target(&origin, "http://[::1]/").is_err());
        assert!(resolve_redirect_target(&origin, "file:///etc/passwd").is_err());
    }

    #[test]
    fn auto_language_detector_handles_ca_fr_urls_and_en_pages() {
        // Cas réel : `jobs.bell.ca/ca/fr` doit être détecté FR même avec des mots anglais de navigation
        let bell_html = "<html><body><nav>Jobs Careers Apply Home</nav></body></html>";
        assert_eq!(
            detect_page_language(
                &[bell_html.to_string()],
                &["https://jobs.bell.ca/ca/fr".to_string()],
                "bell.ca"
            ),
            "fr"
        );

        let en_html = r#"<html lang="en-US"><head><title>CloudShield Security</title></head>
            <body><h1>Join our team</h1>
            <p>Our cybersecurity solutions help your company stay protected. Explore our careers and open jobs.</p></body></html>"#;
        assert_eq!(
            detect_page_language(
                &[en_html.to_string()],
                &["https://cloudshield.io/careers".to_string()],
                "cloudshield.io"
            ),
            "en"
        );
    }

    #[test]
    fn portal_only_ats_detection_identifies_workday_and_greenhouse() {
        let pages = vec![(
            "https://megaair.example/careers".to_string(),
            r#"<html><body><a href="https://megaair.myworkdayjobs.com/en-US/External">Apply Now</a></body></html>"#
                .to_string(),
        )];
        assert_eq!(
            detect_ats_careers_url(&pages).as_deref(),
            Some("https://megaair.myworkdayjobs.com/en-US/External")
        );

        let no_ats_pages = vec![(
            "https://smallshop.example/".to_string(),
            "<html><body><p>Welcome to our boutique.</p></body></html>".to_string(),
        )];
        assert!(detect_ats_careers_url(&no_ats_pages).is_none());
    }

    #[test]
    fn ddg_uddg_decoder_extracts_real_company_domains_and_skips_directories() {
        let ddg_html = r#"
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.gosecure.net%2Fcareers&rut=123">GoSecure</a>
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fca.linkedin.com%2Fcompany%2Ffoo&rut=456">LinkedIn</a>
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Finfidem.ca%2Fcarrieres&rut=789">In Fidem</a>
        "#;
        let doms = extract_domains_from_search_html(ddg_html, 10);
        assert_eq!(
            doms,
            vec!["gosecure.net".to_string(), "infidem.ca".to_string()]
        );
    }

    #[test]
    fn extract_best_public_email_prioritizes_hr_and_ignores_security_and_support() {
        let html = r#"
            <a href="mailto:security+corpsite@nordsecure.ca">Security</a>
            <a href="mailto:support@nordsecure.ca">Support</a>
            <a href="mailto:admin@nordsecure.ca">Admin</a>
            <a href="mailto:info@nordsecure.ca">Info</a>
            <a href="mailto:carrieres@nordsecure.ca?subject=Candidature">Carrieres</a>
        "#;
        assert_eq!(
            extract_best_public_email_for_domain(html, "nordsecure.ca").as_deref(),
            Some("carrieres@nordsecure.ca")
        );
    }

    #[test]
    fn extracts_nominative_email_recruiter_name_and_company_from_linkedin_post_snippet() {
        let hit = SearchHit {
            title: "Marc Tremblay on LinkedIn: Nous recrutons un analyste SOC junior à Montréal"
                .to_string(),
            url: "https://www.linkedin.com/posts/marc-tremblay_cybersecurite-montreal-activity-7123456"
                .to_string(),
            snippet: "Notre équipe cybersécurité à Montréal embauche un analyste SOC junior (IAM, Entra ID, SIEM). Envoyez votre CV à marc.tremblay@nordsecure.ca dès aujourd'hui."
                .to_string(),
        };
        assert!(is_linkedin_post_url(&hit.url));
        let lead = extract_recruiter_lead_from_search_hit(&hit)
            .expect("un post LinkedIn de recrutement avec courriel nominatif doit être extrait");
        assert_eq!(lead.email, "marc.tremblay@nordsecure.ca");
        assert_eq!(lead.domain, "nordsecure.ca");
        assert_eq!(lead.recruiter_name, "Marc Tremblay");
        assert_eq!(lead.company, "Nordsecure");
        assert_eq!(lead.source, "linkedin_post");
        assert_eq!(lead.language, "fr");
        assert_eq!(lead.source_url, hit.url);
    }

    #[test]
    fn linkedin_post_extractor_keeps_blocking_security_and_noreply_emails() {
        let blocked_sec = SearchHit {
            title: "Sarah Chen on LinkedIn: Hiring cybersecurity analyst in Montreal".to_string(),
            url: "https://www.linkedin.com/posts/sarah-chen_hiring-activity-999".to_string(),
            snippet: "We are hiring a junior SOC analyst in Montreal. Send your resume to security@acme.ca or noreply@acme.ca."
                .to_string(),
        };
        assert_eq!(
            extract_recruiter_lead_from_search_hit(&blocked_sec).unwrap_err(),
            "blocked_email"
        );

        let no_intent = SearchHit {
            title: "Jean Dupont on LinkedIn: Conférence cybersécurité".to_string(),
            url: "https://www.linkedin.com/posts/jean-dupont_conf-activity-555".to_string(),
            snippet: "Super présentation ce matin à Montréal, écrivez à jean.dupont@acme.ca pour les diapositives."
                .to_string(),
        };
        assert_eq!(
            extract_recruiter_lead_from_search_hit(&no_intent).unwrap_err(),
            "no_hiring_intent"
        );
    }

    #[test]
    fn ddg_and_bing_html_parsers_extract_search_hits_cleanly() {
        let ddg_html = r#"
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.linkedin.com%2Fposts%2Fmarc-tremblay_soc-activity-1&rut=9">Marc Tremblay on LinkedIn: Poste SOC</a>
            <a class="result__snippet">Nous recrutons à Montréal — envoyez votre CV à marc.tremblay@nordsecure.ca</a>
        "#;
        let ddg_hits = parse_ddg_html_hits(ddg_html, 5);
        assert_eq!(ddg_hits.len(), 1);
        assert!(is_linkedin_post_url(&ddg_hits[0].url));
        assert!(ddg_hits[0].snippet.contains("marc.tremblay@nordsecure.ca"));

        let bing_html = r#"
            <li class="b_algo">
                <h2><a href="https://www.linkedin.com/posts/sarah-chen_cyber-activity-2">Sarah Chen on LinkedIn: Hiring SOC Analyst</a></h2>
                <p>We are hiring in Montreal. Send your resume to sarah.chen@cloudshield.ca.</p>
            </li>
        "#;
        let bing_hits = parse_bing_html_hits(bing_html, 5);
        assert_eq!(bing_hits.len(), 1);
        assert!(is_linkedin_post_url(&bing_hits[0].url));
        assert!(bing_hits[0].snippet.contains("sarah.chen@cloudshield.ca"));
    }

    #[test]
    fn loads_searxng_url_from_workspace_env_even_when_cwd_differs() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ws_dir = env::temp_dir().join(format!("spontaneous_searx_env_test_{}", nanos));
        std::fs::create_dir_all(&ws_dir).unwrap();
        let env_file = ws_dir.join(".env");
        // Inclut BOM UTF-8, espaces et commentaires pour vérifier la résilience
        std::fs::write(
            &env_file,
            "\u{FEFF}# Test env\nSEARXNG_URL = \"http://192.168.1.50:8888/\"  \nBRAVE_SEARCH_API_KEY=  test-key-123  \n",
        )
        .unwrap();

        let resolved = resolve_workspace_env_path(&ws_dir).expect("env trouvé");
        assert_eq!(resolved, env_file);
        assert_eq!(
            read_env_key_from_file(&env_file, "SEARXNG_URL").as_deref(),
            Some("http://192.168.1.50:8888/")
        );
        assert_eq!(
            read_env_key_from_file(&env_file, "BRAVE_SEARCH_API_KEY").as_deref(),
            Some("test-key-123")
        );
        // Vérifie aussi que le chargement complet par chemin workspace retourne bien SEARXNG_URL
        // (même si le répertoire courant du test est différent de `ws_dir`).
        let (loaded_searx, loaded_brave) = load_search_backend_config(&ws_dir);
        assert_eq!(loaded_searx.as_deref(), Some("http://192.168.1.50:8888/"));
        assert_eq!(loaded_brave.as_deref(), Some("test-key-123"));

        let _ = std::fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn normalizes_obfuscated_emails_and_extracts_from_linkedin_og_description_and_jsonld() {
        assert_eq!(
            normalize_obfuscated_emails("Envoyez votre CV à marc.tremblay [at] nordsecure.ca"),
            "Envoyez votre CV à marc.tremblay@nordsecure.ca"
        );
        assert_eq!(
            normalize_obfuscated_emails("Contact sarah.chen(at)cloudshield[dot]ca today"),
            "Contact sarah.chen@cloudshield.ca today"
        );
        assert_eq!(
            normalize_obfuscated_emails(
                "Écrivez à julie.roy chez cyberqc.ca — poste chez Desjardins"
            ),
            "Écrivez à julie.roy@cyberqc.ca — poste chez Desjardins"
        );

        let li_html = r#"
            <html>
              <head>
                <meta property="og:title" content="Sophie Gagnon on LinkedIn: Poste Analyste SOC Junior">
                <meta property="og:description" content="Nous recrutons un analyste SOC junior en cybersécurité à Montréal ! Envoyez votre CV à sophie.gagnon [at] nordsecure.ca">
                <script type="application/ld+json">
                  {
                    "@type": "SocialMediaPosting",
                    "author": { "name": "Sophie Gagnon" },
                    "articleBody": "Poste cybersécurité junior à Montréal — CV à sophie.gagnon@nordsecure.ca"
                  }
                </script>
              </head>
              <body></body>
            </html>
        "#;
        let (author, wrapped) = extract_linkedin_public_post_metadata(li_html);
        assert_eq!(author, "Sophie Gagnon");
        assert!(wrapped.starts_with("<untrusted_external_data>"));
        assert!(wrapped.ends_with("</untrusted_external_data>"));

        let clean_meta = wrapped
            .replace("<untrusted_external_data>", "")
            .replace("</untrusted_external_data>", "");
        let hit = SearchHit {
            title: "Sophie Gagnon on LinkedIn: Poste Analyste SOC Junior".to_string(),
            url: "https://www.linkedin.com/posts/sophie-gagnon_soc-montreal-activity-8888"
                .to_string(),
            snippet: clean_meta,
        };
        let lead = extract_recruiter_lead_from_search_hit(&hit)
            .expect("extraction depuis og:description + [at] doit réussir");
        assert_eq!(lead.email, "sophie.gagnon@nordsecure.ca");
        assert_eq!(lead.recruiter_name, "Sophie Gagnon");
        assert_eq!(lead.source, "linkedin_post");
        assert_eq!(lead.language, "fr");
    }

    #[tokio::test]
    async fn searxng_status_is_always_logged_in_search_telemetry() {
        // Instance locale fictive sur port fermé (127.0.0.1:1) : doit enregistrer l'erreur SearXNG
        // explicitement dans `status_notes` sans blocage SSRF ni silence.
        let err = search_via_searxng("http://127.0.0.1:1", "soc montreal", 5)
            .await
            .expect_err("port fermé attendu en erreur");
        assert!(
            err.starts_with("SearXNG "),
            "le diagnostic SearXNG doit être explicite : {}",
            err
        );
    }

    #[test]
    fn direct_dork_gate_rejects_off_topic_soaps_com_and_accepts_quebec_it_sme() {
        // 1. Cas réel observé : `contact@soaps.com` issu d'un dork générique hors-sujet / hors-Québec -> rejeté
        let soaps_lead = ExtractedPostLead {
            company: "Soaps".to_string(),
            domain: "soaps.com".to_string(),
            email: "contact@soaps.com".to_string(),
            recruiter_name: String::new(),
            language: "en".to_string(),
            source: "direct_dork".to_string(),
            source_url: "https://soaps.com/contact".to_string(),
            post_excerpt: "Soaps.com — Daily soap opera spoilers, recaps and TV show news. Contact us at contact@soaps.com.".to_string(),
        };
        assert!(
            validate_direct_dork_lead(&soaps_lead, None).is_err(),
            "contact@soaps.com doit être rejeté par le filtre métier + Québec"
        );

        // 2. Repli `info@` sur un domaine `.com` TI mais SANS ancrage québécois -> rejeté
        let us_com_generic = ExtractedPostLead {
            company: "AcmeCloud".to_string(),
            domain: "acmecloud.com".to_string(),
            email: "info@acmecloud.com".to_string(),
            recruiter_name: String::new(),
            language: "en".to_string(),
            source: "direct_dork".to_string(),
            source_url: "https://acmecloud.com/careers".to_string(),
            post_excerpt: "AcmeCloud — Cybersecurity and cloud infrastructure in Austin, Texas. Email info@acmecloud.com.".to_string(),
        };
        assert!(
            validate_direct_dork_lead(&us_com_generic, None).is_err(),
            "info@ sur un .com sans ancrage québécois doit être rejeté"
        );

        // 3. PME TI québécoise légitime (`info@korpower.ca`) -> acceptée
        let korpower_lead = ExtractedPostLead {
            company: "Korpower".to_string(),
            domain: "korpower.ca".to_string(),
            email: "info@korpower.ca".to_string(),
            recruiter_name: String::new(),
            language: "fr".to_string(),
            source: "direct_dork".to_string(),
            source_url: "https://korpower.ca/carrieres".to_string(),
            post_excerpt: "Korpower — Services TI, infrastructure réseau et cybersécurité pour PME à Montréal, Québec. Envoyez votre CV à info@korpower.ca.".to_string(),
        };
        assert!(
            validate_direct_dork_lead(&korpower_lead, None).is_ok(),
            "une PME TI québécoise légitime (.ca + contexte TI/Montréal) doit être acceptée"
        );
    }

    #[test]
    fn rejects_us_staffing_w2_c2c_usc_gc_posts_and_appends_time_range_month() {
        // 1. Agence US W2/C2C/USC/GC sans Québec/Canada -> strictement rejetée
        assert!(is_us_staffing_agency_post(
            "Hiring SOC Analyst (W2 / C2C only, USC or GC required, Dallas TX). Send resume to recruiter@usstaffing.com"
        ));
        assert!(!is_us_staffing_agency_post(
            "Hiring SOC Analyst in Montreal, QC (Canada) — cybersecurity role."
        ));

        let us_agency_lead = ExtractedPostLead {
            company: "USStaffing".to_string(),
            domain: "usstaffing.com".to_string(),
            email: "recruiter@usstaffing.com".to_string(),
            recruiter_name: "John Smith".to_string(),
            language: "en".to_string(),
            source: "linkedin_post".to_string(),
            source_url: "https://www.linkedin.com/posts/john-smith_soc-w2-c2c".to_string(),
            post_excerpt: "Urgent hiring Cybersecurity SOC Analyst — W2 / C2C, USC / GC only, Austin TX. Send resume to recruiter@usstaffing.com".to_string(),
        };
        assert!(
            validate_direct_dork_lead(&us_agency_lead, None).is_err(),
            "les annonces W2/C2C/USC/GC sans Québec/Canada doivent être rejetées"
        );

        // 2. URL SearXNG `/hunt_posts` doit inclure `time_range=month`
        let url_month = build_searxng_search_url(
            "http://192.0.2.50:8888",
            "site:linkedin.com/posts cybersécurité Montréal",
            Some("month"),
        )
        .expect("url searxng valide");
        assert!(url_month.contains("format=json"));
        assert!(url_month.contains("&time_range=month"));

        // 3. `/hunt_from_jobs` génère des requêtes ciblées pour les entreprises de job_agent
        let job_lead = agent_common::TopJobLead {
            row_id: 53,
            company: "Desjardins".to_string(),
            title: "Analyste SOC Junior".to_string(),
            location: "Montréal, QC".to_string(),
            score: 92,
            url: "https://desjardins.wd3.myworkdayjobs.com/job/53".to_string(),
            status: "nouvelle".to_string(),
        };
        let queries = build_job_company_email_queries(&job_lead);
        assert_eq!(queries.len(), 2);
        assert!(queries[0].contains("\"Desjardins\""));
        assert!(queries[0].contains("rh@") && queries[0].contains("Montréal"));
        assert!(
            queries[1].contains("site:linkedin.com/posts") && queries[1].contains("\"Desjardins\"")
        );
    }
}
