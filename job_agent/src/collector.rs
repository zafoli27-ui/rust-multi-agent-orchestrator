//! Collecteur multi-sources d'offres d'emploi (Québec / Grand Montréal & Montérégie).
//! Sources sans CAPTCHA : Guichet-Emplois Canada (QC), Jobillico (QC), Remotive (IT/DevOps CA/Global)
//! et Adzuna Canada (si configuré dans `.env`).
//! Inclut les filtres déterministes `is_location_allowed` et `is_off_topic_role`.

use crate::context::CandidateContext;
use crate::db::compute_job_id;
use regex::Regex;
use reqwest::Client;
use serde_json::Value;
use std::collections::HashSet;
use std::env;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RawJob {
    pub id: String,
    pub source: String,
    pub title: String,
    pub company: String,
    pub location: String,
    pub salary: String,
    pub published_at: String,
    pub url: String,
    pub description: String,
}

fn clean_html(input: &str) -> String {
    static RE_TAGS: OnceLock<Regex> = OnceLock::new();
    static RE_WS: OnceLock<Regex> = OnceLock::new();
    let re_tags = RE_TAGS.get_or_init(|| Regex::new(r"<[^>]+>").expect("regex valide"));
    let re_ws = RE_WS.get_or_init(|| Regex::new(r"\s+").expect("regex valide"));

    let without_tags = re_tags.replace_all(input, " ");
    let decoded = without_tags
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&rsquo;", "'")
        .replace("&nbsp;", " ");
    re_ws.replace_all(&decoded, " ").trim().to_string()
}

/// Filtre géographique dur et déterministe :
/// - Accepte uniquement les postes situés dans le **Grand Montréal ou la Montérégie**
///   OU explicitement en **télétravail admissible au Québec / Canada / Worldwide**
///   (en excluant `Americas`, `LATAM`, `US only`, `United States`, `USA`).
/// - Rejette tout poste présentiel/hybride hors Grand Montréal / Montérégie (ON, SK, AB, BC, etc.).
pub fn is_location_allowed(lieu: &str, titre: &str, description: &str) -> bool {
    let loc = lieu.to_lowercase();
    let title_l = titre.to_lowercase();
    let desc_l = description.to_lowercase();

    // 1. Villes du Grand Montréal et de la Montérégie (toujours acceptées)
    let grand_montreal_monteregie = [
        "longueuil",
        "brossard",
        "saint-hubert",
        "st-hubert",
        "boucherville",
        "saint-bruno",
        "st-bruno",
        "saint-lambert",
        "st-lambert",
        "chambly",
        "la prairie",
        "laprairie",
        "candiac",
        "châteauguay",
        "chateauguay",
        "saint-jean-sur-richelieu",
        "beloeil",
        "sainte-julie",
        "ste-julie",
        "varennes",
        "saint-constant",
        "delson",
        "sainte-catherine",
        "greenfield park",
        "lemoyne",
        "montérégie",
        "monteregie",
        "rive-sud",
        "montréal",
        "montreal",
        "grand montréal",
        "grand montreal",
        "laval",
        "dorval",
        "saint-laurent",
        "st-laurent",
        "pointe-claire",
        "anjou",
        "verdun",
        "lasalle",
        "westmount",
        "outremont",
        "lachine",
        "kirkland",
        "dollard-des-ormeaux",
        "terrebonne",
        "blainville",
        "repentigny",
        "boisbriand",
        "mirabel",
        "vaudreuil",
    ];
    if grand_montreal_monteregie.iter().any(|c| loc.contains(c)) {
        return true;
    }

    // 2. Exclusions explicites des zones étrangères / ambiguës pour le télétravail
    let blocked_regions = [
        "americas",
        "latam",
        "latin america",
        "us only",
        "usa only",
        "united states",
        "u.s. only",
        "usa",
        "europe only",
        "emea",
        "uk only",
        "apac",
    ];
    if blocked_regions.iter().any(|m| loc.contains(m)) {
        return false;
    }

    // 3. Exclusions des provinces / villes canadiennes hors Grand Montréal & Montérégie (sauf télétravail explicite QC/CA)
    let is_explicit_remote = loc.contains("télétravail")
        || loc.contains("teletravail")
        || loc.contains("remote")
        || loc.contains("à distance")
        || title_l.contains("télétravail")
        || title_l.contains("remote")
        || desc_l.contains("100% télétravail")
        || desc_l.contains("100 % télétravail")
        || desc_l.contains("full remote");

    let outside_cities_provinces = [
        "(on)",
        "(sk)",
        "(ab)",
        "(bc)",
        "(mb)",
        "(nb)",
        "(ns)",
        "(nl)",
        "(pe)",
        "ontario",
        "saskatchewan",
        "alberta",
        "british columbia",
        "colombie-britannique",
        "manitoba",
        "toronto",
        "markham",
        "north york",
        "mississauga",
        "brampton",
        "ottawa",
        "waterloo",
        "regina",
        "saskatoon",
        "calgary",
        "edmonton",
        "vancouver",
        "victoria",
        "winnipeg",
        "halifax",
        "berthierville",
        "gatineau",
        "sherbrooke",
        "trois-rivières",
        "saguenay",
        "lévis",
        "levis",
        "rimouski",
        "drummondville",
        "granby",
        "victoriaville",
        "shawinigan",
    ];
    if outside_cities_provinces.iter().any(|m| loc.contains(m)) {
        return false;
    }

    // 4. Télétravail explicitement admissible au Québec / Canada / Worldwide
    if is_explicit_remote {
        let eligible_remote = loc.contains("québec")
            || loc.contains("quebec")
            || loc.contains("qc")
            || loc.contains("canada")
            || loc.contains("worldwide")
            || loc.contains("anywhere")
            || loc == "télétravail"
            || loc == "remote";
        return eligible_remote;
    }

    false
}

/// Filtre métier déterministe anti-hors-sujet : retourne `true` si le poste est purement
/// développement web/logiciel, vente, marketing ou non-TI sans composante sécurité/infra/support TI.
pub fn is_off_topic_role(titre: &str, description: &str) -> bool {
    let t = titre.to_lowercase();
    let d = description.to_lowercase();

    let cyber_it_anchors = [
        "cybersécurité",
        "cybersecurite",
        "cybersecurity",
        "sécurité",
        "securite",
        "security",
        "soc ",
        " soc",
        "siem",
        "iam",
        "active directory",
        "entra id",
        "incident",
        "forensi",
        "dfir",
        "malware",
        "vulnérabilité",
        "vulnerability",
        "technicien informatique",
        "support informatique",
        "soutien informatique",
        "support technique",
        "soutien technique",
        "administrateur système",
        "administrateur systeme",
        "sysadmin",
        "system administrator",
        "systems administrator",
        "infrastructure ti",
        "réseau",
        "reseau",
        "network",
        "noc ",
        "helpdesk",
        "help desk",
        "it technician",
        "it support",
        "devops",
        "cloud engineer",
    ];
    let has_target_role = cyber_it_anchors.iter().any(|a| t.contains(a));
    if has_target_role {
        return false;
    }

    let off_topic_title_markers = [
        "wordpress",
        "frontend",
        "front-end",
        "front end",
        "full-stack",
        "fullstack",
        "full stack",
        "react",
        "angular",
        "vue.js",
        "shopify",
        "sales",
        "ventes",
        "vendeur",
        "account executive",
        "business development",
        "office assistant",
        "adjoint administratif",
        "plomberie",
        "électricité",
        "électricien",
        "entrepreneur",
        "marketing",
        "seo ",
        "copywriter",
        "graphic designer",
        "data engineer",
        "data scientist",
        "ios developer",
        "android developer",
        "mobile developer",
        "php developer",
        "ruby developer",
        "qa engineer",
        "comptable",
        "ressources humaines",
    ];

    if off_topic_title_markers.iter().any(|m| t.contains(m)) {
        return true;
    }

    // Rejet supplémentaire si le titre parle de "developer"/"développeur" sans sécurité/infra/IT
    if (t.contains("developer") || t.contains("développeur") || t.contains("developpeur"))
        && !d.contains("cybersécurité")
        && !d.contains("cybersecurity")
        && !d.contains("soc")
        && !d.contains("siem")
    {
        return true;
    }

    false
}

/// Lance la collecte sur toutes les sources publiques Québec/Canada configurées et déduplique en mémoire.
pub async fn collect_jobs(ctx: &CandidateContext) -> Vec<RawJob> {
    let client = Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut all_jobs = Vec::new();
    let mut seen_ids = HashSet::new();

    // 1. Guichet-Emplois Canada ciblé Québec / Grand Montréal (jusqu'à 25 offres par requête)
    for query in ctx.search_queries.iter().take(8) {
        match fetch_guichet_emplois_qc(&client, query).await {
            Ok(jobs) => {
                println!(
                    "[collect] Guichet-Emplois QC ('{}') : {} offre(s) retenue(s)",
                    query,
                    jobs.len()
                );
                for job in jobs {
                    if seen_ids.insert(job.id.clone()) {
                        all_jobs.push(job);
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[collect] Guichet-Emplois QC ('{}') indisponible : {}",
                    query, e
                );
            }
        }
    }

    // 2. Jobillico (Québec / Grand Montréal & Rive-Sud — sans CAPTCHA)
    for query in ctx.search_queries.iter().take(6) {
        match fetch_jobillico_qc(&client, query).await {
            Ok(jobs) => {
                println!(
                    "[collect] Jobillico QC ('{}') : {} offre(s) retenue(s)",
                    query,
                    jobs.len()
                );
                for job in jobs {
                    if seen_ids.insert(job.id.clone()) {
                        all_jobs.push(job);
                    }
                }
            }
            Err(e) => {
                eprintln!("[collect] Jobillico QC ('{}') indisponible : {}", query, e);
            }
        }
    }

    // 3. Adzuna Canada API (optionnel si ADZUNA_APP_ID & ADZUNA_APP_KEY présents dans .env)
    if let (Ok(app_id), Ok(app_key)) = (env::var("ADZUNA_APP_ID"), env::var("ADZUNA_APP_KEY"))
        && !app_id.trim().is_empty()
        && !app_key.trim().is_empty()
    {
        for query in ctx.search_queries.iter().take(4) {
            match fetch_adzuna_canada(&client, &app_id, &app_key, query).await {
                Ok(jobs) => {
                    println!(
                        "[collect] Adzuna CA ('{}') : {} offre(s) retenue(s)",
                        query,
                        jobs.len()
                    );
                    for job in jobs {
                        if seen_ids.insert(job.id.clone()) {
                            all_jobs.push(job);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[collect] Adzuna CA ('{}') erreur : {}", query, e);
                }
            }
        }
    }

    // 4. Remotive — uniquement catégories DevOps/Sysadmin et Information Technology, Canada/Worldwide uniquement
    match fetch_remotive_targeted(&client, ctx).await {
        Ok(jobs) => {
            println!(
                "[collect] Remotive (IT/DevOps CA/Worldwide) : {} offre(s) retenue(s)",
                jobs.len()
            );
            for job in jobs {
                if seen_ids.insert(job.id.clone()) {
                    all_jobs.push(job);
                }
            }
        }
        Err(e) => {
            eprintln!("[collect] Remotive indisponible : {}", e);
        }
    }

    all_jobs
}

/// Collecte Guichet-Emplois Canada filtrée sur la province de Québec (`fprov=QC`) et Montréal/Longueuil.
async fn fetch_guichet_emplois_qc(client: &Client, query: &str) -> Result<Vec<RawJob>, String> {
    let resp = client
        .get("https://www.guichetemplois.gc.ca/jobsearch/jobsearch")
        .query(&[
            ("searchstring", query),
            ("locationstring", "Montréal, QC"),
            ("fprov", "QC"),
            ("sort", "D"),
        ])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let html = resp.text().await.map_err(|e| e.to_string())?;
    static RE_ARTICLE: OnceLock<Regex> = OnceLock::new();
    static RE_TITLE: OnceLock<Regex> = OnceLock::new();
    static RE_BUSINESS: OnceLock<Regex> = OnceLock::new();
    static RE_LOCATION: OnceLock<Regex> = OnceLock::new();
    static RE_SALARY: OnceLock<Regex> = OnceLock::new();
    static RE_DATE: OnceLock<Regex> = OnceLock::new();

    let re_article = RE_ARTICLE.get_or_init(|| {
        Regex::new(r#"(?s)<article[^>]*id="article-(\d+)"[^>]*>(.*?)</article>"#)
            .expect("regex valide")
    });
    let re_title = RE_TITLE.get_or_init(|| {
        Regex::new(r#"(?s)<span class="noctitle"[^>]*>(.*?)</span>"#).expect("regex valide")
    });
    let re_business = RE_BUSINESS.get_or_init(|| {
        Regex::new(r#"(?s)<li class="business"[^>]*>(.*?)</li>"#).expect("regex valide")
    });
    let re_location = RE_LOCATION.get_or_init(|| {
        Regex::new(r#"(?s)<li class="location"[^>]*>(.*?)</li>"#).expect("regex valide")
    });
    let re_salary = RE_SALARY.get_or_init(|| {
        Regex::new(r#"(?s)<li class="salary"[^>]*>(.*?)</li>"#).expect("regex valide")
    });
    let re_date = RE_DATE.get_or_init(|| {
        Regex::new(r#"(?s)<li class="date"[^>]*>(.*?)</li>"#).expect("regex valide")
    });

    let mut jobs = Vec::new();
    for cap in re_article.captures_iter(&html).take(25) {
        let post_id = cap[1].trim();
        let body = &cap[2];

        let title = re_title
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .unwrap_or_default();
        if title.is_empty() {
            continue;
        }

        let company = re_business
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Employeur non précisé".to_string());

        let location = re_location
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .map(|s| {
                s.trim_start_matches("Emplacement")
                    .trim_start_matches("Lieu")
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Montréal (QC)".to_string());

        let salary = re_salary
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .map(|s| s.trim_start_matches("Salaire").trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Non précisé".to_string());

        let published_at = re_date
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Inconnue".to_string());

        let url = format!(
            "https://www.guichetemplois.gc.ca/jobsearch/jobposting/{}",
            post_id
        );
        let description = format!(
            "Poste : {} | Entreprise : {} | Lieu : {} | Salaire : {} | Requête : {}",
            title, company, location, salary, query
        );

        if !is_location_allowed(&location, &title, &description)
            || is_off_topic_role(&title, &description)
        {
            continue;
        }

        let id = compute_job_id(&company, &title, &location);
        jobs.push(RawJob {
            id,
            source: "Guichet-Emplois".to_string(),
            title,
            company,
            location,
            salary,
            published_at,
            url,
            description,
        });
    }

    Ok(jobs)
}

/// Encode un texte pour paramètre de requête URL (`skwd=...`).
pub fn url_encode_query(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.trim().as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{:02X}", other)),
        }
    }
    out
}

/// Construit une URL de recherche Jobillico valide en dernier recours (jamais de lien mort `#`).
pub fn build_jobillico_search_url(title: &str, company: &str) -> String {
    let query = if company.is_empty() || company == "Employeur non précisé" {
        title.to_string()
    } else {
        format!("{} {}", title, company)
    };
    format!(
        "https://www.jobillico.com/recherche-emploi?skwd={}&l=Montr%C3%A9al",
        url_encode_query(&query)
    )
}

/// Normalise une URL Jobillico (fiche directe `/fr/offre-d-emploi/...` ou `/voir-offre/...`,
/// lien partenaire `data-partner-redirect-link`, ou repli recherche valide).
fn resolve_jobillico_url(
    raw_href: &str,
    partner_link: Option<&str>,
    title: &str,
    company: &str,
) -> String {
    let href = raw_href.trim();
    let href_lower = href.to_lowercase();
    let href_invalid = href.is_empty()
        || href == "#"
        || href.starts_with('#')
        || href_lower.starts_with("javascript:");

    if !href_invalid {
        let clean = href.split('?').next().unwrap_or(href).trim();
        let candidate = if clean.starts_with("https://") || clean.starts_with("http://") {
            clean.to_string()
        } else if clean.starts_with('/') {
            format!("https://www.jobillico.com{}", clean)
        } else {
            String::new()
        };

        if (candidate.starts_with("https://www.jobillico.com/fr/offre-d-emploi/")
            || candidate.starts_with("https://www.jobillico.com/en/job-offer/")
            || candidate.starts_with("https://www.jobillico.com/voir-offre/"))
            && !candidate.ends_with('#')
        {
            return candidate;
        }
    }

    if let Some(partner) = partner_link {
        let p = partner.trim().replace("&amp;", "&");
        let p_lower = p.to_lowercase();
        let is_tracker = p_lower.contains("click.appcast.io")
            || p_lower.contains("doubleclick.")
            || p_lower.contains("adclick");
        if (p.starts_with("https://") || p.starts_with("http://"))
            && !p.ends_with('#')
            && !is_tracker
        {
            return p;
        }
    }

    build_jobillico_search_url(title, company)
}

/// Collecte publique sur Jobillico (Montréal / Rive-Sud / Québec — sans CAPTCHA).
pub async fn fetch_jobillico_qc(client: &Client, query: &str) -> Result<Vec<RawJob>, String> {
    let resp = client
        .get("https://www.jobillico.com/recherche-emploi")
        .query(&[("skwd", query), ("l", "Montréal")])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let html = resp.text().await.map_err(|e| e.to_string())?;
    static RE_CARD: OnceLock<Regex> = OnceLock::new();
    static RE_TITLE_ANCHOR: OnceLock<Regex> = OnceLock::new();
    static RE_HREF: OnceLock<Regex> = OnceLock::new();
    static RE_PARTNER: OnceLock<Regex> = OnceLock::new();
    static RE_COMPANY: OnceLock<Regex> = OnceLock::new();
    static RE_DESC: OnceLock<Regex> = OnceLock::new();
    static RE_SALARY: OnceLock<Regex> = OnceLock::new();
    static RE_POS: OnceLock<Regex> = OnceLock::new();
    static RE_TIME: OnceLock<Regex> = OnceLock::new();

    let re_card = RE_CARD.get_or_init(|| {
        Regex::new(
            r#"(?s)<header class="[^"]*v2-se-card__head">(.*?)</header>(.*?)<li class="list__item v2-se-card__meta__item v2-se-card__meta__item--fav">"#,
        )
        .expect("regex valide")
    });
    let re_title_anchor = RE_TITLE_ANCHOR.get_or_init(|| {
        Regex::new(r#"(?s)<h2 class="v2-se-card__title[^"]*">\s*<a([^>]*)>(.*?)</a>"#)
            .expect("regex valide")
    });
    let re_href = RE_HREF.get_or_init(|| Regex::new(r#"href="([^"]*)""#).expect("regex valide"));
    let re_partner = RE_PARTNER.get_or_init(|| {
        Regex::new(r#"data-partner-redirect-link="([^"]*)""#).expect("regex valide")
    });
    let re_company = RE_COMPANY.get_or_init(|| {
        Regex::new(r#"(?s)<h3 class="v2-se-card__company"[^>]*>(.*?)</h3>"#).expect("regex valide")
    });
    let re_desc = RE_DESC.get_or_init(|| {
        Regex::new(r#"(?s)<p class="v2-se-card__desc[^"]*">(.*?)</p>"#).expect("regex valide")
    });
    let re_salary = RE_SALARY.get_or_init(|| {
        Regex::new(r#"(?s)icon--information--money"></span>\s*<p[^>]*>(.*?)</p>"#)
            .expect("regex valide")
    });
    let re_pos = RE_POS.get_or_init(|| {
        Regex::new(r#"(?s)icon--information--position"></span>\s*<p[^>]*>(.*?)</p>"#)
            .expect("regex valide")
    });
    let re_time = RE_TIME
        .get_or_init(|| Regex::new(r#"<time[^>]*datetime="([^"]+)""#).expect("regex valide"));

    let mut jobs = Vec::new();
    for cap in re_card.captures_iter(&html).take(25) {
        let head = &cap[1];
        let body = &cap[2];

        // Ignore les cartes sponsorisées génériques hors requête
        if head.contains("gtm_searchEngine-featuredJob") {
            continue;
        }

        let Some(ta) = re_title_anchor.captures(head) else {
            continue;
        };
        let attrs = &ta[1];
        let title = clean_html(&ta[2]);
        if title.is_empty() {
            continue;
        }

        let company = re_company
            .captures(head)
            .map(|c| clean_html(&c[1]))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Employeur non précisé".to_string());

        let raw_href = re_href
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        let partner_link = re_partner
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim());
        let url = resolve_jobillico_url(raw_href, partner_link, &title, &company);

        let desc_snippet = re_desc
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .unwrap_or_default();

        let location = re_pos
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Québec".to_string());

        let salary = re_salary
            .captures(body)
            .map(|c| clean_html(&c[1]))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Non précisé".to_string());

        let published_at = re_time
            .captures(body)
            .map(|c| c[1].trim().to_string())
            .unwrap_or_else(|| "Inconnue".to_string());

        let description = if desc_snippet.is_empty() {
            format!(
                "Poste : {} | Entreprise : {} | Lieu : {}",
                title, company, location
            )
        } else {
            desc_snippet
        };

        if !is_location_allowed(&location, &title, &description)
            || is_off_topic_role(&title, &description)
        {
            continue;
        }

        let id = compute_job_id(&company, &title, &location);
        jobs.push(RawJob {
            id,
            source: "Jobillico".to_string(),
            title,
            company,
            location,
            salary,
            published_at,
            url,
            description,
        });
    }

    Ok(jobs)
}

/// Collecte via l'API officielle Adzuna Canada (si configurée dans `.env`).
async fn fetch_adzuna_canada(
    client: &Client,
    app_id: &str,
    app_key: &str,
    query: &str,
) -> Result<Vec<RawJob>, String> {
    let resp = client
        .get("https://api.adzuna.com/v1/api/jobs/ca/search/1")
        .query(&[
            ("app_id", app_id),
            ("app_key", app_key),
            ("what", query),
            ("where", "Montreal"),
            ("results_per_page", "20"),
            ("sort_by", "date"),
        ])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let json: Value = resp.json().await.map_err(|e| e.to_string())?;
    let mut jobs = Vec::new();

    if let Some(results) = json["results"].as_array() {
        for item in results {
            let title = item["title"].as_str().unwrap_or("").trim().to_string();
            let company = item["company"]["display_name"]
                .as_str()
                .unwrap_or("Employeur non précisé")
                .trim()
                .to_string();
            let location = item["location"]["display_name"]
                .as_str()
                .unwrap_or("Canada")
                .trim()
                .to_string();
            let url = item["redirect_url"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            let description = clean_html(item["description"].as_str().unwrap_or(""));
            let published_at = item["created"].as_str().unwrap_or("Inconnue").to_string();

            let salary = match (item["salary_min"].as_f64(), item["salary_max"].as_f64()) {
                (Some(min), Some(max)) => format!("{:.0} - {:.0} CAD", min, max),
                (Some(min), None) => format!("À partir de {:.0} CAD", min),
                _ => "Non précisé".to_string(),
            };

            if title.is_empty()
                || url.is_empty()
                || !is_location_allowed(&location, &title, &description)
                || is_off_topic_role(&title, &description)
            {
                continue;
            }

            let id = compute_job_id(&company, &title, &location);
            jobs.push(RawJob {
                id,
                source: "Adzuna CA".to_string(),
                title,
                company,
                location,
                salary,
                published_at,
                url,
                description,
            });
        }
    }

    Ok(jobs)
}

/// Collecte Remotive restreinte aux catégories `devops` et `information-technology`,
/// filtrée strictement sur `Canada` ou `Worldwide` (exclut `Americas`, `LATAM`, `USA`).
async fn fetch_remotive_targeted(
    client: &Client,
    ctx: &CandidateContext,
) -> Result<Vec<RawJob>, String> {
    let mut jobs = Vec::new();
    let mut seen = HashSet::new();

    let kw_lowers: Vec<String> = ctx
        .priority_keywords
        .iter()
        .map(|k| k.to_lowercase())
        .chain(
            [
                "security",
                "cyber",
                "soc",
                "siem",
                "iam",
                "infosec",
                "helpdesk",
                "it support",
                "sysadmin",
                "active directory",
                "entra",
                "network",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .collect();

    for category in ["devops", "information-technology"] {
        let resp = client
            .get("https://remotive.com/api/remote-jobs")
            .query(&[("category", category), ("limit", "40")])
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if !resp.status().is_success() {
            continue;
        }

        let json: Value = resp.json().await.map_err(|e| e.to_string())?;
        if let Some(list) = json["jobs"].as_array() {
            for item in list {
                let location_raw = item["candidate_required_location"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let loc_l = location_raw.to_lowercase();

                // Exclure explicitement Americas, LATAM, USA / US only
                if loc_l.contains("americas")
                    || loc_l.contains("latam")
                    || loc_l.contains("usa")
                    || loc_l.contains("united states")
                    || loc_l.contains("us only")
                {
                    continue;
                }

                // Accepter strictement Canada ou Worldwide / Anywhere
                let ok_ca_world = loc_l.is_empty()
                    || loc_l.contains("canada")
                    || loc_l.contains("worldwide")
                    || loc_l.contains("anywhere");
                if !ok_ca_world {
                    continue;
                }

                let title = item["title"].as_str().unwrap_or("").trim().to_string();
                let company = item["company_name"]
                    .as_str()
                    .unwrap_or("Employeur non précisé")
                    .trim()
                    .to_string();
                let url = item["url"].as_str().unwrap_or("").trim().to_string();
                let raw_desc = clean_html(item["description"].as_str().unwrap_or(""));
                let description: String = raw_desc.chars().take(1200).collect();

                if title.is_empty() || url.is_empty() || is_off_topic_role(&title, &description) {
                    continue;
                }

                let combined = format!("{} {}", title, description).to_lowercase();
                if !kw_lowers.iter().any(|k| combined.contains(k)) {
                    continue;
                }

                let final_location = if location_raw.is_empty() {
                    "Télétravail (Worldwide)".to_string()
                } else {
                    format!("Télétravail ({})", location_raw)
                };
                if !is_location_allowed(&final_location, &title, &description) {
                    continue;
                }

                let salary = item["salary"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Non précisé")
                    .to_string();
                let published_at = item["publication_date"]
                    .as_str()
                    .unwrap_or("Inconnue")
                    .to_string();

                let id = compute_job_id(&company, &title, &final_location);
                if seen.insert(id.clone()) {
                    jobs.push(RawJob {
                        id,
                        source: "Remotive".to_string(),
                        title,
                        company,
                        location: final_location,
                        salary,
                        published_at,
                        url,
                        description,
                    });
                }
            }
        }
    }

    Ok(jobs)
}
