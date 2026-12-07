//! Chargement du contexte privé (`profil.md`, `criteres.md`, `instructions.md`)
//! et extraction dynamique des mots-clés et requêtes de recherche.

use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CandidateContext {
    pub base_dir: PathBuf,
    pub profil: String,
    pub criteres: String,
    pub instructions: String,
    pub search_queries: Vec<String>,
    pub priority_keywords: Vec<String>,
    pub priority_employers: Vec<String>,
}

/// Détecte le dossier racine de `job_agent` de manière portable.
pub fn resolve_job_agent_dir() -> PathBuf {
    let candidates = [
        PathBuf::from("./job_agent"),
        PathBuf::from("."),
        PathBuf::from("../job_agent"),
        PathBuf::from("C:/Agents/job_agent"),
    ];

    for dir in &candidates {
        if dir.join("contexte").join("profil.md").exists()
            || dir.join("contexte").join("criteres.md").exists()
        {
            return dir.clone();
        }
    }

    for dir in &candidates {
        if dir.join("contexte").exists() {
            return dir.clone();
        }
    }

    PathBuf::from("./job_agent")
}

fn read_context_file(dir: &Path, filename: &str) -> Result<String, String> {
    let path = dir.join("contexte").join(filename);
    fs::read_to_string(&path).map_err(|e| {
        format!(
            "Impossible de lire {} ({}). Copiez le fichier *.example.md correspondant si besoin.",
            path.display(),
            e
        )
    })
}

/// Charge les trois fichiers de contexte privés et génère dynamiquement les mots-clés.
pub fn load_context() -> Result<CandidateContext, String> {
    let base_dir = resolve_job_agent_dir();
    let profil = read_context_file(&base_dir, "profil.md")?;
    let criteres = read_context_file(&base_dir, "criteres.md")?;
    let instructions = read_context_file(&base_dir, "instructions.md")
        .unwrap_or_else(|_| String::new());

    let priority_keywords = extract_backtick_keywords(&criteres);
    let search_queries = extract_search_queries(&criteres, &profil);
    let priority_employers = extract_priority_employers(&criteres);

    Ok(CandidateContext {
        base_dir,
        profil,
        criteres,
        instructions,
        search_queries,
        priority_keywords,
        priority_employers,
    })
}

/// Extrait les mots-clés entourés de backticks dans `criteres.md` (ex. `SOC`, `SIEM`, `Active Directory`),
/// en excluant les noms de fichiers, dossiers ou extensions techniques.
fn extract_backtick_keywords(criteres: &str) -> Vec<String> {
    let re = Regex::new(r"`([^`]{2,40})`").expect("regex valide");
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for cap in re.captures_iter(criteres) {
        let kw = cap[1].trim();
        let lower = kw.to_lowercase();
        let is_file_or_dir = lower == "job_agent"
            || lower == ".gitignore"
            || lower.starts_with('.')
            || lower.contains('/')
            || lower.contains('\\')
            || lower.ends_with(".md")
            || lower.ends_with(".rs")
            || lower.ends_with(".toml")
            || lower.ends_with(".env")
            || lower.ends_with(".db")
            || lower.ends_with(".pdf")
            || lower.ends_with(".docx");

        if !kw.is_empty() && !kw.starts_with('[') && !is_file_or_dir && seen.insert(lower) {
            out.push(kw.to_string());
        }
    }
    out
}

/// Extrait les requêtes de recherche ciblées à partir des titres de postes dans `criteres.md`.
fn extract_search_queries(criteres: &str, profil: &str) -> Vec<String> {
    let mut queries = Vec::new();
    let mut seen = HashSet::new();
    let mut in_postes_section = false;

    for raw_line in criteres.lines() {
        let line = raw_line.trim();
        if line.starts_with("## 1.") || line.to_lowercase().contains("postes visés") {
            in_postes_section = true;
            continue;
        }
        if in_postes_section && line.starts_with("## ") {
            break;
        }
        if in_postes_section && line.starts_with("- ") {
            let content = line.trim_start_matches("- ").trim();
            for part in content.split('/') {
                // Nettoie les parenthèses longues pour obtenir une requête de recherche propre
                let clean = part
                    .split('(')
                    .next()
                    .unwrap_or(part)
                    .trim();
                if clean.len() >= 4 && clean.len() <= 45 {
                    let key = clean.to_lowercase();
                    if seen.insert(key) {
                        queries.push(clean.to_string());
                    }
                }
            }
        }
    }

    // Repli si aucun poste n'a été trouvé dans criteres.md
    if queries.is_empty() {
        let lower_profil = profil.to_lowercase();
        if lower_profil.contains("cybersécurité") || lower_profil.contains("soc") {
            queries.extend([
                "Analyste cybersécurité".to_string(),
                "SOC Analyst".to_string(),
                "Cybersecurity Analyst".to_string(),
                "Technicien informatique".to_string(),
            ]);
        } else {
            queries.push("IT Specialist".to_string());
        }
    }

    // Conserve un jeu équilibré des 8 meilleures requêtes pour la collecte
    queries.truncate(8);
    queries
}

/// Extrait les noms d'employeurs prioritaires listés dans `criteres.md`.
fn extract_priority_employers(criteres: &str) -> Vec<String> {
    let mut employers = Vec::new();
    let mut seen = HashSet::new();
    let mut in_section = false;

    for raw_line in criteres.lines() {
        let line = raw_line.trim();
        if line.to_lowercase().contains("employeurs prioritaires") && line.starts_with("##") {
            in_section = true;
            continue;
        }
        if in_section && line.starts_with("## ") {
            break;
        }
        if in_section && line.starts_with("- ") {
            let content = if let Some(idx) = line.find(':') {
                &line[idx + 1..]
            } else {
                line.trim_start_matches("- ")
            };
            for item in content.split(',') {
                let clean = item
                    .trim()
                    .trim_end_matches('.')
                    .replace("**", "");
                if clean.len() >= 2 && clean.len() <= 40 && !clean.starts_with('[') {
                    let lower = clean.to_lowercase();
                    if seen.insert(lower) {
                        employers.push(clean);
                    }
                }
            }
        }
    }

    employers
}
