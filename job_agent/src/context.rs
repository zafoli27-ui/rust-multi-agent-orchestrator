//! Chargement du contexte privé (`profil.md`, `criteres.md`, `instructions.md`)
//! et extraction dynamique des mots-clés et requêtes de recherche.

use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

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
    let instructions =
        read_context_file(&base_dir, "instructions.md").unwrap_or_else(|_| String::new());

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
    static RE_BT: OnceLock<Regex> = OnceLock::new();
    let re = RE_BT.get_or_init(|| Regex::new(r"`([^`]{2,40})`").expect("regex valide"));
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

/// Extrait les requêtes de recherche ciblées à partir des titres de postes dans `criteres.md`,
/// en incluant un socle équilibré de requêtes locales Québec/Canada accessibles (cybersécurité, SOC, IAM, AD, N2/sysadmin).
fn extract_search_queries(criteres: &str, profil: &str) -> Vec<String> {
    let mut queries = Vec::new();
    let mut seen = HashSet::new();

    // Socle prioritaire ciblé Québec / Grand Montréal (si le profil est orienté cyber/TI)
    let lower_all = format!("{} {}", criteres, profil).to_lowercase();
    if lower_all.contains("cybersécurité")
        || lower_all.contains("soc")
        || lower_all.contains("active directory")
    {
        for q in [
            "analyste cybersécurité",
            "analyste sécurité informatique",
            "technicien sécurité informatique",
            "analyste SOC",
            "gestion des accès IAM",
            "administrateur Active Directory",
            "technicien informatique niveau 2",
            "administrateur systèmes réseau",
        ] {
            if seen.insert(q.to_lowercase()) {
                queries.push(q.to_string());
            }
        }
    }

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
                let clean = part.split('(').next().unwrap_or(part).trim();
                if clean.len() >= 5 && clean.len() <= 45 {
                    let key = clean.to_lowercase();
                    if key != "tier 1" && seen.insert(key) {
                        queries.push(clean.to_string());
                    }
                }
            }
        }
    }

    if queries.is_empty() {
        queries.push("IT Specialist".to_string());
    }

    queries.truncate(10);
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
                let clean = item.trim().trim_end_matches('.').replace("**", "");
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
