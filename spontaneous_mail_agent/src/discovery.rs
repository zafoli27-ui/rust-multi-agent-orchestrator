//! Découverte d'entreprises, garde-fou SSRF, validation syntaxique d'adresses courriel,
//! blocage `noreply` et vérification DNS MX réelle en Rust (`hickory-resolver`).

use crate::db::normalize_domain;
use hickory_resolver::TokioResolver;
use regex::Regex;
use reqwest::{Client, Url, redirect};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::Duration;

const HTTP_TIMEOUT_SECS: u64 = 10;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;

/// Préfixes locaux non-humains / automatisés strictement rejetés avant tout brouillon ou envoi.
const BLOCKED_LOCAL_PARTS: &[&str] = &[
    "noreply",
    "no-reply",
    "no_reply",
    "donotreply",
    "do-not-reply",
    "do_not_reply",
    "mailer-daemon",
    "postmaster",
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
    "dmca",
    "billing",
    "invoice",
    "invoices",
    "webmaster",
    "hostmaster",
    "root",
    "spam",
    "example",
    "test",
    "press",
    "media",
];

/// Domaines d'agrégateurs, réseaux sociaux ou annuaires exclus de `/discover`.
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
    "google.com",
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
];

#[derive(Debug, Clone)]
pub struct DiscoveredProspect {
    pub company: String,
    pub domain: String,
    pub email: String,
    pub sector: String,
    pub language: String,
    pub source: String,
    pub mx_hosts: Vec<String>,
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

/// Validation syntaxique stricte d'une adresse courriel + rejet des adresses `noreply`/génériques invalides.
/// Retourne `(email_normalisé, domaine_normalisé)` si valide.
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
    if !is_host_ssrf_safe(domain) {
        return Err(format!("domaine non public ou interdit : '{}'", domain));
    }
    if BLOCKED_LOCAL_PARTS
        .iter()
        .any(|blocked| local == *blocked || local.starts_with(&format!("{}+", blocked)))
        || local.contains("noreply")
        || local.contains("no-reply")
        || local.contains("donotreply")
        || local.contains("do-not-reply")
    {
        return Err(format!(
            "adresse automatisée ou non-humaine rejetée : '{}'",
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

/// Télécharge une page HTTP/HTTPS publique avec garde-fou SSRF (résolution DNS vérifiée
/// avant connexion, redirections désactivées, timeout 10 s et plafond 512 Ko).
async fn fetch_public_page_ssrf_safe(client: &Client, url_str: &str) -> Result<String, String> {
    let parsed = Url::parse(url_str).map_err(|_| "URL invalide".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("seuls HTTP et HTTPS sont autorisés".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "hôte manquant dans l'URL".to_string())?;
    if !is_host_ssrf_safe(host) {
        return Err(format!("blocage SSRF : hôte interdit ({})", host));
    }

    // Résolution DNS explicite avant connexion pour bloquer toute résolution vers IP privée/loopback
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

    let mut resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| format!("échec HTTP ({})", sanitize_http_err(&e)))?;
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

    Ok(String::from_utf8_lossy(&buf).into_owned())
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
        .user_agent("Mozilla/5.0 (compatible; RustOutreachResearch/1.0)")
        .build()
        .map_err(|e| format!("client HTTP impossible : {}", sanitize_http_err(&e)))
}

/// Extrait et classe par pertinence RH/carrières/sécurité les adresses courriel publiques
/// présentes dans un document HTML pour un domaine donné.
pub fn extract_best_public_email_for_domain(html: &str, domain: &str) -> Option<String> {
    static RE_MAIL: OnceLock<Regex> = OnceLock::new();
    let re = RE_MAIL.get_or_init(|| {
        Regex::new(r"(?i)\b([a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+)\b")
            .expect("regex mail extract")
    });

    let norm_domain = normalize_domain(domain);
    let mut candidates: Vec<(i32, String)> = Vec::new();
    let mut seen = HashSet::new();

    for cap in re.captures_iter(html) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let Ok((email, mail_domain)) = validate_email_address(raw) else {
            continue;
        };
        if mail_domain != norm_domain && !mail_domain.ends_with(&format!(".{}", norm_domain)) {
            continue;
        }
        if !seen.insert(email.clone()) {
            continue;
        }
        let local = email.split('@').next().unwrap_or("");
        let priority = match local {
            "rh" | "hr" | "carrieres" | "careers" | "recrutement" | "recruiting" | "talent"
            | "talents" | "jobs" | "emploi" | "emplois" | "people" => 100,
            "securite" | "security" | "soc" | "cyber" | "cybersecurite" | "infosec" | "ti"
            | "it" => 90,
            "bonjour" | "hello" | "contact" | "info" => 60,
            _ if local.contains("rh")
                || local.contains("career")
                || local.contains("recruit")
                || local.contains("talent")
                || local.contains("job")
                || local.contains("sec") =>
            {
                80
            }
            _ => 40,
        };
        candidates.push((priority, email));
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, e)| e)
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

/// Inspecte les pages publiques officielles d'un domaine (`/`, `/carrieres`, `/careers`,
/// `/contact`, `/nous-joindre`) pour extraire une adresse RH/carrières/sécurité valide.
pub async fn probe_domain_for_public_email(domain: &str) -> Result<String, String> {
    let norm = normalize_domain(domain);
    if !is_host_ssrf_safe(&norm) {
        return Err(format!("domaine refusé par le garde-fou SSRF : {}", norm));
    }
    let client = build_safe_http_client()?;
    let paths = [
        "/carrieres",
        "/careers",
        "/contact",
        "/nous-joindre",
        "/contact-us",
        "/",
    ];
    for path in paths {
        let url = format!("https://{}{}", norm, path);
        if let Ok(html) = fetch_public_page_ssrf_safe(&client, &url).await
            && let Some(email) = extract_best_public_email_for_domain(&html, &norm)
        {
            return Ok(email);
        }
    }
    Err(format!(
        "aucune adresse publique RH/carrières/contact détectée sur https://{}",
        norm
    ))
}

/// Parse les arguments de `/add <domaine_ou_email> [secteur] [fr|en]` et valide syntaxe + MX.
pub async fn resolve_manual_prospect(
    target: &str,
    sector_opt: Option<&str>,
    lang_opt: Option<&str>,
) -> Result<DiscoveredProspect, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Usage : /add <domaine_ou_email> [secteur] [fr|en]".to_string());
    }

    let (email, domain) = if trimmed.contains('@') {
        validate_email_address(trimmed)?
    } else {
        let dom = normalize_domain(trimmed);
        if !is_host_ssrf_safe(&dom) {
            return Err(format!("domaine invalide ou bloqué (SSRF) : {}", dom));
        }
        let extracted = probe_domain_for_public_email(&dom).await?;
        validate_email_address(&extracted)?
    };

    let mx_hosts = verify_domain_mx(&domain).await?;
    let language = match lang_opt.map(|s| s.trim().to_lowercase()).as_deref() {
        Some("en") => "en".to_string(),
        _ => "fr".to_string(),
    };
    let sector = sector_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("TI / Cybersécurité")
        .to_string();

    Ok(DiscoveredProspect {
        company: company_name_from_domain(&domain),
        domain,
        email,
        sector,
        language,
        source: "manual".to_string(),
        mx_hosts,
    })
}

/// Prospection assistée `/discover <mots_cles>` : découvre des sites officiels d'entreprises
/// publiques via DuckDuckGo HTML, filtre les annuaires/réseaux sociaux, extrait une adresse
/// publique RH/carrières/sécurité sur les pages officielles (SSRF-hardened) et vérifie MX.
pub async fn discover_prospects(
    keywords: &str,
    max_results: usize,
) -> Result<Vec<DiscoveredProspect>, String> {
    let q = keywords.trim();
    if q.is_empty() {
        return Err("Usage : /discover <mots_cles> (ex. /discover MSSP SOC Montreal)".to_string());
    }

    let client = build_safe_http_client()?;
    let encoded_q: String = q
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_string()
            } else if c.is_whitespace() {
                "+".to_string()
            } else {
                format!("%{:02X}", c as u32 & 0xFF)
            }
        })
        .collect();
    let search_url = format!(
        "https://html.duckduckgo.com/html/?q={}+careers+OR+carrieres+OR+contact",
        encoded_q
    );
    let html = fetch_public_page_ssrf_safe(&client, &search_url).await?;

    static RE_URL: OnceLock<Regex> = OnceLock::new();
    let re_url = RE_URL.get_or_init(|| {
        Regex::new(r#"https?://([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)"#).expect("regex url")
    });

    let mut domains = Vec::new();
    let mut seen = HashSet::new();
    for cap in re_url.captures_iter(&html) {
        let raw_host = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let dom = normalize_domain(raw_host);
        if dom.is_empty() || !is_host_ssrf_safe(&dom) {
            continue;
        }
        if IGNORED_DISCOVERY_DOMAINS
            .iter()
            .any(|ig| dom == *ig || dom.ends_with(&format!(".{}", ig)))
        {
            continue;
        }
        if seen.insert(dom.clone()) {
            domains.push(dom);
        }
        if domains.len() >= 12 {
            break;
        }
    }

    let lang = if q.to_lowercase().contains("english")
        || q.to_lowercase().contains("toronto")
        || q.to_lowercase().contains("canada")
    {
        "en"
    } else {
        "fr"
    };

    let mut found = Vec::new();
    for dom in domains {
        if found.len() >= max_results {
            break;
        }
        let Ok(mx_hosts) = verify_domain_mx(&dom).await else {
            continue;
        };
        let Ok(email) = probe_domain_for_public_email(&dom).await else {
            continue;
        };
        if let Ok((clean_email, clean_dom)) = validate_email_address(&email) {
            found.push(DiscoveredProspect {
                company: company_name_from_domain(&clean_dom),
                domain: clean_dom,
                email: clean_email,
                sector: q.to_string(),
                language: lang.to_string(),
                source: format!("discover:{}", q),
                mx_hosts,
            });
        }
    }

    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_syntax_validation_and_noreply_blocking() {
        let (email, dom) = validate_email_address("  RH@NordSecure.CA ").expect("email valide");
        assert_eq!(email, "rh@nordsecure.ca");
        assert_eq!(dom, "nordsecure.ca");

        assert!(validate_email_address("noreply@nordsecure.ca").is_err());
        assert!(validate_email_address("no-reply@nordsecure.ca").is_err());
        assert!(validate_email_address("DoNotReply@nordsecure.ca").is_err());
        assert!(validate_email_address("postmaster@nordsecure.ca").is_err());
        assert!(validate_email_address("invalid-email").is_err());
        assert!(validate_email_address("bad..dot@nordsecure.ca").is_err());
        assert!(validate_email_address("user@localhost").is_err());
        assert!(validate_email_address("user@192.168.1.50").is_err());
    }

    #[test]
    fn ssrf_guard_blocks_localhost_rfc1918_and_cloud_metadata() {
        assert!(!is_host_ssrf_safe("localhost"));
        assert!(!is_host_ssrf_safe("127.0.0.1"));
        assert!(!is_host_ssrf_safe("10.0.0.5"));
        assert!(!is_host_ssrf_safe("172.16.0.1"));
        assert!(!is_host_ssrf_safe("192.168.1.50"));
        assert!(!is_host_ssrf_safe("169.254.169.254"));
        assert!(!is_host_ssrf_safe("metadata.google.internal"));
        assert!(!is_host_ssrf_safe("printer.local"));
        assert!(!is_host_ssrf_safe("::1"));
        assert!(!is_ip_public(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_host_ssrf_safe("nordsecure.ca"));
        assert!(is_ip_public(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn extract_best_public_email_prioritizes_hr_and_ignores_noreply_or_foreign_domains() {
        let html = r#"
            <a href="mailto:noreply@nordsecure.ca">No Reply</a>
            <a href="mailto:careers@otherdomain.com">Other</a>
            <a href="mailto:info@nordsecure.ca">Info</a>
            <a href="mailto:carrieres@nordsecure.ca">Carrieres</a>
        "#;
        assert_eq!(
            extract_best_public_email_for_domain(html, "nordsecure.ca").as_deref(),
            Some("carrieres@nordsecure.ca")
        );
    }
}
