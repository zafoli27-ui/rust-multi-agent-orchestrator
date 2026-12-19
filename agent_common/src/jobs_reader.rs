//! Helper en **lecture seule** (`SQLITE_OPEN_READ_ONLY`) permettant d'extraire les entreprises
//! et postes des offres les mieux scorées dans `job_agent/memoire/jobs.db`.

use rusqlite::{Connection, OpenFlags, params};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopJobLead {
    pub row_id: i64,
    pub company: String,
    pub title: String,
    pub location: String,
    pub score: i32,
    pub url: String,
    pub status: String,
}

/// Résout le chemin de la base SQLite de `job_agent` (`<workspace>/job_agent/memoire/jobs.db`).
pub fn job_agent_db_path(workspace_dir: &Path) -> PathBuf {
    workspace_dir
        .join("job_agent")
        .join("memoire")
        .join("jobs.db")
}

/// Lit en lecture seule jusqu'à `limit` entreprises distinctes les mieux scorées dans `jobs.db`
/// (hors offres `ignoree` et hors entreprises génériques vides/confidentielles), triées par score
/// décroissant puis date de découverte.
pub fn read_top_job_companies_from_db(
    db_path: &Path,
    min_score: i32,
    limit: usize,
) -> Result<Vec<TopJobLead>, String> {
    if !db_path.is_file() {
        return Err(format!(
            "Base job_agent introuvable : {}",
            db_path.display()
        ));
    }

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("Ouverture lecture seule jobs.db impossible : {}", e))?;

    let fetch_cap = (limit.max(1) * 6).clamp(20, 300) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT rowid, company, title, location, score, url, status
             FROM jobs
             WHERE status != 'ignoree'
               AND score >= ?1
               AND TRIM(company) != ''
             ORDER BY score DESC, discovered_at DESC
             LIMIT ?2",
        )
        .map_err(|e| format!("Requête lecture jobs.db impossible : {}", e))?;

    let rows = stmt
        .query_map(params![min_score, fetch_cap], |r| {
            Ok(TopJobLead {
                row_id: r.get(0)?,
                company: r.get(1)?,
                title: r.get(2)?,
                location: r.get(3)?,
                score: r.get(4)?,
                url: r.get(5)?,
                status: r.get(6)?,
            })
        })
        .map_err(|e| format!("Exécution lecture jobs.db impossible : {}", e))?;

    let mut out = Vec::new();
    let mut seen_companies = HashSet::new();

    for lead in rows.filter_map(Result::ok) {
        let comp_clean = lead.company.trim();
        let comp_norm = comp_clean.to_lowercase();
        if comp_clean.len() < 2
            || matches!(
                comp_norm.as_str(),
                "inconnu"
                    | "inconnue"
                    | "confidentiel"
                    | "confidentielle"
                    | "confidential"
                    | "unknown"
                    | "n/a"
                    | "non précisé"
                    | "non précise"
            )
        {
            continue;
        }
        if seen_companies.insert(comp_norm) {
            out.push(lead);
            if out.len() >= limit {
                break;
            }
        }
    }

    Ok(out)
}

/// Raccourci workspace : lit les entreprises des meilleures offres scorées dans `job_agent/memoire/jobs.db`.
pub fn read_top_job_companies(
    workspace_dir: &Path,
    min_score: i32,
    limit: usize,
) -> Result<Vec<TopJobLead>, String> {
    let db_path = job_agent_db_path(workspace_dir);
    read_top_job_companies_from_db(&db_path, min_score, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn reads_distinct_top_scored_companies_read_only_and_skips_ignored() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!("agent_common_jobs_test_{}", nanos));
        let mem_dir = tmp_dir.join("job_agent").join("memoire");
        fs::create_dir_all(&mem_dir).unwrap();
        let db_path = mem_dir.join("jobs.db");

        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE jobs (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                company TEXT NOT NULL,
                location TEXT NOT NULL,
                salary TEXT NOT NULL,
                published_at TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT NOT NULL,
                score INTEGER NOT NULL,
                score_reason TEXT NOT NULL,
                matched_skills TEXT NOT NULL,
                missing_skills TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'nouvelle',
                notified INTEGER NOT NULL DEFAULT 0,
                discovered_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .unwrap();

        let insert_sql = "INSERT INTO jobs VALUES (?1,'Jobillico',?2,?3,'Montréal, QC','','2026-12-18',?4,'',?5,'','','',?6,0,'2026-12-18T10:00:00Z','2026-12-18T10:00:00Z')";
        conn.execute(
            insert_sql,
            params![
                "j1",
                "Analyste SOC Junior",
                "NordSecure",
                "https://nordsecure.ca/jobs/1",
                92,
                "nouvelle"
            ],
        )
        .unwrap();
        // Deuxième poste chez la même entreprise (score moindre) -> doit être dédupliqué
        conn.execute(
            insert_sql,
            params![
                "j2",
                "Technicien TI",
                "nordsecure",
                "https://nordsecure.ca/jobs/2",
                80,
                "nouvelle"
            ],
        )
        .unwrap();
        // Offre ignorée -> doit être exclue
        conn.execute(
            insert_sql,
            params![
                "j3",
                "Cuisinier",
                "Bistro QC",
                "https://bistro.ca/jobs/3",
                99,
                "ignoree"
            ],
        )
        .unwrap();
        // Deuxième entreprise légitime
        conn.execute(
            insert_sql,
            params![
                "j4",
                "Analyste IAM",
                "Desjardins",
                "https://desjardins.wd3.myworkdayjobs.com/job/4",
                86,
                "sauvegardee"
            ],
        )
        .unwrap();
        // Score sous le seuil -> doit être exclue
        conn.execute(
            insert_sql,
            params![
                "j5",
                "Stagiaire",
                "PetiteFirme",
                "https://petite.ca/job/5",
                55,
                "nouvelle"
            ],
        )
        .unwrap();
        drop(conn);

        let top = read_top_job_companies(&tmp_dir, 70, 5).expect("read top companies");
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].company, "NordSecure");
        assert_eq!(top[0].title, "Analyste SOC Junior");
        assert_eq!(top[0].score, 92);
        assert_eq!(top[1].company, "Desjardins");
        assert_eq!(top[1].score, 86);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
