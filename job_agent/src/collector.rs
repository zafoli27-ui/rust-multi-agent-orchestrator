//! Collecteur multi-sources d'offres d'emploi (Québec / Canada).
//! Utilise exclusivement des API officielles et pages publiques autorisées (aucun contournement CAPTCHA).

use crate::context::CandidateContext;
use crate::db::compute_job_id;
use regex::Regex;
use reqwest::Client;
use serde_json::Value;
use std::collections::HashSet;
use std::env;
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
    let re_tags = Regex::new(r"<[^>]+>").expect("regex valide");
    let without_tags = re_tags.replace_all(input, " ");
    let decoded = without_tags
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    let re_ws = Regex::new(r"\s+").expect("regex valide");
    re_ws.replace_all(&decoded, " ").trim().to_string()
}

/// Vérifie si une offre respecte le filtre géographique strict :
/// Grand Montréal, Montérégie (Longueuil, Brossard, Saint-Hubert, etc.) ou télétravail explicite.
/// Exclut les postes en présentiel hors Grand Montréal / Montérégie (ex. Ontario, Saskatchewan, etc.).
pub fn is_location_allowed(location: &str, description: &str) -> bool {
    let loc = location.to_lowercase();
    let desc = description.to_lowercase();

    let is_explicit_remote = loc.contains("télétravail")
        || loc.contains("teletravail")
        || loc.contains("remote")
        || loc.contains("à distance")
        || desc.contains("100% télétravail")
        || desc.contains("100 % télétravail")
        || desc.contains("full remote");
    if is_explicit_remote {
        return true;
    }

    let grand_montreal_monteregie = [
        "longueuil",
        "saint-hubert",
        "st-hubert",
        "brossard",
        "montérégie",
        "monteregie",
        "rive-sud",
        "boucherville",
        "saint-bruno",
        "saint-lambert",
        "chambly",
        "laprairie",
        "la prairie",
        "candiac",
        "châteauguay",
        "saint-jean-sur-richelieu",
        "montréal",
        "montreal",
        "laval",
        "westmount",
        "dorval",
        "pointe-claire",
        "saint-laurent",
        "st-laurent",
        "verdun",
        "lasalle",
        "anjou",
        "terrebonne",
        "blainville",
        "repentigny",
    ];
    if grand_montreal_monteregie.iter().any(|city| loc.contains(city)) {
        return true;
    }

    // Rejet explicite des provinces / villes hors Grand Montréal & Montérégie en présentiel
    let outside_markers = [
        "(on)", "(sk)", "(ab)", "(bc)", "(mb)", "(nb)", "(ns)", "(nl)", "(pe)",
        "ontario", "saskatchewan", "alberta", "british columbia", "manitoba",
        "toronto", "markham", "north york", "mississauga", "brampton", "ottawa",
        "regina", "saskatoon", "calgary", "edmonton", "vancouver", "winnipeg",
        "halifax", "gatineau", "sherbrooke", "trois-rivières", "saguenay", "lévis",
    ];
    if outside_markers.iter().any(|m| loc.contains(m)) {
        return false;
    }

    // Autorise "Québec (QC)" générique uniquement si hybride/télétravail mentionné
    if loc.contains("qc") || loc.contains("québec") || loc.contains("quebec") {
        return desc.contains("hybride") || desc.contains("hybrid");
    }

    false
}

/// Lance la collecte sur toutes les sources publiques configurées et déduplique en mémoire.
pub async fn collect_jobs(ctx: &CandidateContext) -> Vec<RawJob> {
    let client = Client::builder()
        .timeout(Duration::from_secs(25))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) JobAgent/0.1 (Research)")
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut all_jobs = Vec::new();
    let mut seen_ids = HashSet::new();

    // 1. Guichet-Emplois Canada (Montréal / Québec) — source publique officielle du gouvernement du Canada
    let guichet_queries: Vec<String> = ctx
        .search_queries
        .iter()
        .take(4)
        .cloned()
        .collect();
    for query in &guichet_queries {
        match fetch_guichet_emplois(&client, query).await {
            Ok(jobs) => {
                println!(
                    "[collect] Guichet-Emplois ('{}') : {} offre(s) trouvée(s)",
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
                eprintln!("[collect] Guichet-Emplois ('{}') indisponible : {}", query, e);
            }
        }
    }

    // 2. Adzuna Canada API (optionnel si ADZUNA_APP_ID & ADZUNA_APP_KEY présents dans .env)
    if let (Ok(app_id), Ok(app_key)) = (env::var("ADZUNA_APP_ID"), env::var("ADZUNA_APP_KEY")) {
        if !app_id.trim().is_empty() && !app_key.trim().is_empty() {
            for query in ctx.search_queries.iter().take(3) {
                match fetch_adzuna_canada(&client, &app_id, &app_key, query).await {
                    Ok(jobs) => {
                        println!(
                            "[collect] Adzuna CA ('{}') : {} offre(s) trouvée(s)",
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
    }

    // 3. Remotive (API JSON publique gratuite — filtrée Canada / Worldwide + mots-clés profil)
    match fetch_remotive_canada(&client, ctx).await {
        Ok(jobs) => {
            println!(
                "[collect] Remotive (Remote CA/Global) : {} offre(s) pertinente(s)",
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

/// Collecte depuis la recherche publique de Guichet-Emplois Canada (Montréal, QC).
async fn fetch_guichet_emplois(client: &Client, query: &str) -> Result<Vec<RawJob>, String> {
    let resp = client
        .get("https://www.guichetemplois.gc.ca/jobsearch/jobsearch")
        .query(&[
            ("searchstring", query),
            ("locationstring", "Montréal, QC"),
            ("sort", "D"),
        ])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let html = resp.text().await.map_err(|e| e.to_string())?;
    let re_article = Regex::new(r#"(?s)<article[^>]*id="article-(\d+)"[^>]*>(.*?)</article>"#)
        .expect("regex valide");
    let re_title = Regex::new(r#"(?s)<span class="noctitle"[^>]*>(.*?)</span>"#)
        .expect("regex valide");
    let re_business = Regex::new(r#"(?s)<li class="business"[^>]*>(.*?)</li>"#)
        .expect("regex valide");
    let re_location = Regex::new(r#"(?s)<li class="location"[^>]*>(.*?)</li>"#)
        .expect("regex valide");
    let re_salary = Regex::new(r#"(?s)<li class="salary"[^>]*>(.*?)</li>"#)
        .expect("regex valide");
    let re_date = Regex::new(r#"(?s)<li class="date"[^>]*>(.*?)</li>"#)
        .expect("regex valide");

    let mut jobs = Vec::new();
    for cap in re_article.captures_iter(&html).take(12) {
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
            .map(|s| s.trim_start_matches("Lieu").trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Québec / Canada".to_string());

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
        if !is_location_allowed(&location, &description) {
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
            ("results_per_page", "10"),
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
            let url = item["redirect_url"].as_str().unwrap_or("").trim().to_string();
            let description = clean_html(item["description"].as_str().unwrap_or(""));
            let published_at = item["created"]
                .as_str()
                .unwrap_or("Inconnue")
                .to_string();

            let salary = match (item["salary_min"].as_f64(), item["salary_max"].as_f64()) {
                (Some(min), Some(max)) => format!("{:.0} - {:.0} CAD", min, max),
                (Some(min), None) => format!("À partir de {:.0} CAD", min),
                _ => "Non précisé".to_string(),
            };

            if title.is_empty() || url.is_empty() || !is_location_allowed(&location, &description) {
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

/// Collecte depuis l'API publique Remotive (filtrée Canada/Worldwide + pertinence cyber/IT).
async fn fetch_remotive_canada(client: &Client, ctx: &CandidateContext) -> Result<Vec<RawJob>, String> {
    let resp = client
        .get("https://remotive.com/api/remote-jobs")
        .query(&[("limit", "50")])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let json: Value = resp.json().await.map_err(|e| e.to_string())?;
    let mut jobs = Vec::new();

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
                "support",
                "sysadmin",
                "cloud",
                "network",
            ]
            .iter()
            .map(|s| s.to_string()),
        )
        .collect();

    if let Some(list) = json["jobs"].as_array() {
        for item in list {
            let location = item["candidate_required_location"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            let loc_lower = location.to_lowercase();
            let canada_ok = loc_lower.is_empty()
                || loc_lower.contains("canada")
                || loc_lower.contains("worldwide")
                || loc_lower.contains("north america")
                || loc_lower.contains("americas")
                || loc_lower.contains("anywhere");
            if !canada_ok {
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

            let combined = format!("{} {}", title, description).to_lowercase();
            let is_relevant = kw_lowers.iter().any(|k| combined.contains(k));
            if !is_relevant || title.is_empty() || url.is_empty() {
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

            let final_location = if location.is_empty() {
                "Télétravail (Global)".to_string()
            } else {
                format!("Télétravail ({})", location)
            };
            let id = compute_job_id(&company, &title, &final_location);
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

    Ok(jobs)
}
