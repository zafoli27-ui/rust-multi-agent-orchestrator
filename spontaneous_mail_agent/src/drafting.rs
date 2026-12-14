//! Rédaction « Zéro AI Slop » de candidatures spontanées via `ollama_client`
//! (tour RX 7900 XT `qwen4-agent:stable` + repli local ROG), ancrée dans `cv_master.json`
//! et les règles de `rx-node/skills/outreach-email/SKILL.md`, avec vérificateur déterministe.

use crate::db::Prospect;
use ollama_client::{ChatRequestOptions, OllamaConfig, ThinkLevel};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub const MIN_BODY_WORDS: usize = 80;
pub const MAX_BODY_WORDS: usize = 160;
pub const MAX_EM_DASHES: usize = 1;

/// Liste des clichés IA bannis alignée sur `rx-node/skills/outreach-email/SKILL.md`.
const BANNED_AI_SLOP: &[&str] = &[
    "j'espère que ce courriel vous trouve bien",
    "passionné par la cybersécurité",
    "dynamique et motivé",
    "force de proposition",
    "dans un monde en constante évolution",
    "paysage numérique",
    "à la pointe de l'innovation",
    "véritable levier",
    "fort d'une solide expérience",
    "atout majeur",
    "enjeux cruciaux",
    "n'hésitez surtout pas à me contacter",
    "me permet de vous soumettre ma candidature",
    "entreprise leader visionnaire",
    "i hope this email finds you well",
    "i am writing to express my keen interest",
    "passionate about",
    "delve",
    "tapestry",
    "testament to",
    "cutting-edge",
    "dynamic and results-driven",
    "proven track record",
    "leverage my skills",
    "synergy",
    "game-changer",
    "thrilled to",
    "seamless",
    "robust",
    "robuste",
];

const FALLBACK_OUTREACH_SKILL_RULES: &str = "\
Règles strictes Zéro AI Slop :
- Corps du courriel : 80 à 160 mots maximum (hors signature), ton sobre, direct et factuel.
- Objet : 4 à 9 mots, concret et informatif.
- 0 point d'exclamation (!), maximum 1 tiret cadratin (—) dans tout le courriel.
- Bannir tout cliché IA (FR/EN) et toute flatterie artificielle.
- N'inventer aucune expérience, certification, métrique ni outil absent du profil vérifié.
- Zéro placeholder non rempli ([...], <...>, TODO) et zéro syntaxe LaTeX/Markdown.";

#[derive(Debug, Clone, Deserialize)]
pub struct CandidateMaster {
    pub identite: CandidateIdentity,
    #[serde(default)]
    pub resume: String,
    #[serde(default)]
    pub competences: Vec<SkillGroup>,
    #[serde(default)]
    pub experiences: Vec<ExpItem>,
    #[serde(default)]
    pub formations: Vec<EduItem>,
    #[serde(default)]
    pub projets: Vec<ProjItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CandidateIdentity {
    pub nom: String,
    #[serde(default)]
    pub titre: String,
    #[serde(default)]
    pub localisation: String,
    #[serde(default)]
    pub courriel: String,
    #[serde(default)]
    pub telephone: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SkillGroup {
    pub domaine: String,
    #[serde(default)]
    pub elements: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExpItem {
    pub poste: String,
    pub entreprise: String,
    pub dates: String,
    #[serde(default)]
    pub puces: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EduItem {
    pub diplome: String,
    pub etablissement: String,
    pub dates: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjItem {
    pub nom: String,
    #[serde(default)]
    pub puces: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProfileHighlights {
    #[serde(default)]
    pub education_highlight: String,
    #[serde(default)]
    pub personal_projects: Vec<String>,
    #[serde(default)]
    pub field_experience: String,
    #[serde(default)]
    pub target_roles: Vec<String>,
    #[serde(default)]
    pub availability: String,
}

#[derive(Debug, Clone)]
pub struct OutreachDraft {
    pub subject: String,
    pub body: String,
    pub model_used: String,
    pub used_fallback: bool,
}

#[derive(Debug, Deserialize)]
struct LlmOutreachPayload {
    subject: String,
    body: String,
}

fn normalize_cmp(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .filter(|c| !('\u{0300}'..='\u{036F}').contains(c))
        .map(|c| match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' | 'í' | 'ì' => 'i',
            'ô' | 'ö' | 'ó' | 'ò' | 'õ' => 'o',
            'ù' | 'û' | 'ü' | 'ú' => 'u',
            'ç' => 'c',
            '’' | '‘' => '\'',
            _ => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Charge les faits vérifiés du candidat depuis `job_agent/contexte/cv_master.json`.
pub fn load_candidate_master(workspace_dir: &Path) -> Result<CandidateMaster, String> {
    let path = workspace_dir
        .join("job_agent")
        .join("contexte")
        .join("cv_master.json");
    let raw = fs::read_to_string(&path).map_err(|e| {
        format!(
            "Impossible de lire {} ({}). Vérifiez que cv_master.json existe.",
            path.display(),
            e
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("cv_master.json invalide : {}", e))
}

/// Charge le fichier local optionnel `spontaneous_mail_agent/profile_highlights.json`
/// (exclu de Git) complétant `cv_master.json` (fin de bac < 1 an, projets cybersécurité/IA, terrain TI).
pub fn load_profile_highlights(workspace_dir: &Path) -> Option<ProfileHighlights> {
    let path = workspace_dir
        .join("spontaneous_mail_agent")
        .join("profile_highlights.json");
    let raw = fs::read_to_string(&path).ok()?;
    serde_json::from_str::<ProfileHighlights>(&raw).ok()
}

/// Formate les points forts vérifiés du profil pour injection dans le prompt LLM.
pub fn format_highlights_block(highlights: &ProfileHighlights) -> String {
    let mut lines = Vec::new();
    if !highlights.education_highlight.trim().is_empty() {
        lines.push(format!(
            "Formation (fin < 1 an) : {}",
            highlights.education_highlight.trim()
        ));
    }
    if !highlights.field_experience.trim().is_empty() {
        lines.push(format!(
            "Expérience terrain TI : {}",
            highlights.field_experience.trim()
        ));
    }
    if !highlights.personal_projects.is_empty() {
        lines.push(format!(
            "Projets personnels cybersécurité & IA : {}",
            highlights
                .personal_projects
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ; ")
        ));
    }
    if !highlights.target_roles.is_empty() {
        lines.push(format!(
            "Postes visés : {}",
            highlights
                .target_roles
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !highlights.availability.trim().is_empty() {
        lines.push(format!(
            "Disponibilité : {}",
            highlights.availability.trim()
        ));
    }
    lines.join("\n")
}

/// Charge les directives de `rx-node/skills/outreach-email/SKILL.md` (ou repli intégré si absent).
pub fn load_outreach_skill_rules(workspace_dir: &Path) -> String {
    let skill_path = workspace_dir
        .join("rx-node")
        .join("skills")
        .join("outreach-email")
        .join("SKILL.md");
    if let Ok(raw) = fs::read_to_string(&skill_path) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(2400).collect();
        }
    }
    FALLBACK_OUTREACH_SKILL_RULES.to_string()
}

fn summarize_master_facts(master: &CandidateMaster) -> String {
    let skills: Vec<String> = master
        .competences
        .iter()
        .map(|g| {
            let top: Vec<&str> = g.elements.iter().take(6).map(String::as_str).collect();
            format!("{}: {}", g.domaine, top.join(", "))
        })
        .collect();
    let exps: Vec<String> = master
        .experiences
        .iter()
        .map(|e| {
            let top_bullets: Vec<&str> = e.puces.iter().take(2).map(String::as_str).collect();
            if top_bullets.is_empty() {
                format!("{} @ {} ({})", e.poste, e.entreprise, e.dates)
            } else {
                format!(
                    "{} @ {} ({}) : {}",
                    e.poste,
                    e.entreprise,
                    e.dates,
                    top_bullets.join(" / ")
                )
            }
        })
        .collect();
    let edus: Vec<String> = master
        .formations
        .iter()
        .map(|f| format!("{} — {} ({})", f.diplome, f.etablissement, f.dates))
        .collect();
    let projs: Vec<String> = master
        .projets
        .iter()
        .take(3)
        .map(|p| {
            if let Some(first) = p.puces.first() {
                format!("{} ({})", p.nom, first)
            } else {
                p.nom.clone()
            }
        })
        .collect();

    format!(
        "Nom : {}\nTitre : {}\nLocalisation : {}\nRésumé : {}\nCompétences : {}\nExpériences (passé pour celles terminées) : {}\nFormations : {}\nProjets : {}",
        master.identite.nom,
        master.identite.titre,
        master.identite.localisation,
        master.resume,
        skills.join(" | "),
        exps.join(" ; "),
        edus.join(" ; "),
        projs.join(" ; ")
    )
}

/// Compte les mots réels d'un texte.
pub fn count_words(text: &str) -> usize {
    text.split_whitespace()
        .filter(|w| w.chars().any(|c| c.is_alphanumeric()))
        .count()
}

/// Vérificateur déterministe en Rust avant validation d'un brouillon de candidature spontanée :
/// - Rejette tout cliché AI slop banni (FR & EN)
/// - Rejette tout placeholder non rempli (`[...]`, `<...>`, `{{...}}`, `TODO`, `FIXME`, `TBD`)
/// - Rejette tout point d'exclamation (`!`)
/// - Rejette plus d'un tiret cadratin (`—`)
/// - Rejette tout texte hors plage `80..=160` mots ou objet vide / contenant LaTeX `$...$`
pub fn verify_outreach_draft(subject: &str, body: &str) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let subj = subject.trim();
    let body_t = body.trim();

    if subj.is_empty() {
        violations.push("Objet vide".to_string());
    }
    let subj_words = count_words(subj);
    if !(3..=14).contains(&subj_words) {
        violations.push(format!(
            "Longueur d'objet hors plage recommandée ({} mot(s), attendu 3..=14)",
            subj_words
        ));
    }

    let body_words = count_words(body_t);
    if !(MIN_BODY_WORDS..=MAX_BODY_WORDS).contains(&body_words) {
        violations.push(format!(
            "Corps hors plage de mots ({} mots, attendu {}..={})",
            body_words, MIN_BODY_WORDS, MAX_BODY_WORDS
        ));
    }

    let combined = format!("{}\n{}", subj, body_t);

    if combined.contains('!') {
        violations.push("Point d'exclamation interdit dans un courriel sobre".to_string());
    }

    let em_dashes = combined.chars().filter(|&c| c == '—').count();
    if em_dashes > MAX_EM_DASHES {
        violations.push(format!(
            "Trop de tirets cadratins ({} > {} maximum)",
            em_dashes, MAX_EM_DASHES
        ));
    }

    static RE_PLACEHOLDER: OnceLock<Regex> = OnceLock::new();
    let re_ph = RE_PLACEHOLDER.get_or_init(|| {
        Regex::new(r"\[[^\]]{1,60}\]|<[^>]{1,60}>|\{\{[^}]{1,60}\}\}|\b(?:TODO|FIXME|TBD|XXX)\b")
            .expect("regex placeholder")
    });
    if let Some(m) = re_ph.find(&combined) {
        violations.push(format!("Placeholder non rempli détecté : '{}'", m.as_str()));
    }

    static RE_LATEX: OnceLock<Regex> = OnceLock::new();
    let re_latex = RE_LATEX
        .get_or_init(|| Regex::new(r"\$([^\s$](?:[^$\r\n]{0,40}[^\s$])?)\$").expect("regex latex"));
    if let Some(m) = re_latex.find(&combined) {
        violations.push(format!(
            "Syntaxe LaTeX interdite détectée : '{}'",
            m.as_str()
        ));
    }

    let norm = normalize_cmp(&combined);
    for cliche in BANNED_AI_SLOP {
        let nc = normalize_cmp(cliche);
        if !nc.is_empty() && norm.contains(&nc) {
            violations.push(format!("Cliché AI slop banni détecté : '{}'", cliche));
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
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

/// Construit une signature sobre sur lignes séparées (sans tirets cadratins) ajoutée à l'envoi.
pub fn build_signature_block(id: &CandidateIdentity) -> String {
    let mut lines = vec![id.nom.trim().to_string()];
    if !id.titre.trim().is_empty() {
        lines.push(id.titre.trim().to_string());
    }
    let mut contact = Vec::new();
    if !id.localisation.trim().is_empty() {
        contact.push(id.localisation.trim().to_string());
    }
    if !id.telephone.trim().is_empty() {
        contact.push(id.telephone.trim().to_string());
    }
    if !id.courriel.trim().is_empty() {
        contact.push(id.courriel.trim().to_string());
    }
    if !contact.is_empty() {
        lines.push(contact.join(" | "));
    }
    lines.join("\n")
}

/// Génère un brouillon de candidature spontanée vérifié (Zéro AI Slop) via `ollama_client`,
/// ancré dans `cv_master.json`, le fichier optionnel `profile_highlights.json` et le contexte
/// réel de l'entreprise (`prospect.company_context`), en FR ou EN selon `prospect.language`.
pub async fn draft_outreach_email(
    workspace_dir: &Path,
    prospect: &Prospect,
) -> Result<OutreachDraft, String> {
    let master = load_candidate_master(workspace_dir)?;
    let highlights_block = load_profile_highlights(workspace_dir)
        .map(|h| format_highlights_block(&h))
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let skill_rules = load_outreach_skill_rules(workspace_dir);
    let facts = summarize_master_facts(&master);
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();

    let is_en = prospect.language.eq_ignore_ascii_case("en");
    let lang_label = if is_en { "anglais" } else { "français" };
    let angle_guidance = if is_en {
        "Write in natural, concise Canadian/North American professional English. \
         Anchor the opening in the target company's actual activity/IT context (without flattery), \
         highlight that the candidate is finishing a Cybersecurity bachelor's degree (< 1 year left), \
         mention concrete personal cybersecurity & AI engineering projects plus hands-on IT support / \
         Active Directory / Entra ID / L1 incident experience, and close with a simple, direct call to action."
    } else {
        "Rédige en français professionnel naturel (Québec/Canada), sobre et direct. \
         Ancre l'accroche dans l'activité réelle et le contexte TI/cybersécurité de l'entreprise (sans flatterie), \
         mets factuellement de l'avant la fin imminente du baccalauréat en cybersécurité (< 1 an), \
         les projets personnels concrets en cybersécurité et IA ainsi que l'expérience terrain en soutien TI / \
         Active Directory / Entra ID / premier niveau d'incidents, et termine par une proposition d'échange simple."
    };

    let sys_prompt = format!(
        "Tu rédiges un courriel de candidature spontanée professionnel, sobre, naturel et factuel en {lang_label}.\n\
        HIÉRARCHIE : 1. Sécurité et honnêteté factuelle > 2. Format JSON strict > 3. Style sobre sans AI slop.\n\
        ANGLE RÉDACTIONNEL :\n{angle_guidance}\n\
        CONTRAINTES NON NÉGOCIABLES :\n\
        - Date du jour : {today}. Utilise le PASSÉ pour toute expérience terminée avant cette date.\n\
        - Corps (`body`) strictement entre {MIN_BODY_WORDS} et {MAX_BODY_WORDS} mots (hors signature — NE METS PAS de bloc signature à la fin, la signature est ajoutée séparément).\n\
        - Objet (`subject`) : 4 à 9 mots, concret, sans préfixe 'Objet :' ni 'Subject:'.\n\
        - 0 point d'exclamation (!), maximum 1 tiret cadratin (—) dans l'ensemble (objet + corps).\n\
        - ZÉRO placeholder ([...], <...>, TODO), ZÉRO LaTeX ($...$), ZÉRO Markdown (**, `).\n\
        - ZÉRO invention d'expérience, de diplôme, de certification ou de métrique absente des FAITS VÉRIFIÉS.\n\
        - RÈGLES OUTREACH-EMAIL :\n{skill_rules}\n\n\
        Réponds UNIQUEMENT par un objet JSON valide : {{\"subject\": \"...\", \"body\": \"...\"}}."
    );

    let company_context_display = if prospect.company_context.trim().is_empty() {
        format!("{} — secteur {}", prospect.company, prospect.sector)
    } else {
        prospect.company_context.trim().to_string()
    };

    let highlights_section = if highlights_block.is_empty() {
        String::new()
    } else {
        format!(
            "\n\n=== POINTS FORTS VÉRIFIÉS (profile_highlights.json) ===\n{}",
            highlights_block
        )
    };

    let cfg = OllamaConfig::from_env();
    let opts = ChatRequestOptions::structured_reasoning(cfg.num_ctx, ThinkLevel::Medium);
    let mut feedback = String::new();

    for attempt in 1..=2 {
        let user_prompt = format!(
            "=== FAITS VÉRIFIÉS DU CANDIDAT (cv_master.json) ===\n{}{}\n\n\
            === ENTREPRISE CIBLE ===\nEntreprise : {}\nDomaine : {}\nSecteur : {}\nContexte réel extrait du site : {}\nLangue cible : {}\n{}\n\n\
            Produis uniquement l'objet JSON {{\"subject\": \"...\", \"body\": \"...\"}} (le corps doit faire entre 95 et 145 mots, sobre et direct, sans signature finale).",
            facts,
            highlights_section,
            prospect.company,
            prospect.domain,
            prospect.sector,
            company_context_display,
            lang_label,
            feedback
        );

        let messages = vec![
            json!({ "role": "system", "content": sys_prompt }),
            json!({ "role": "user", "content": user_prompt }),
        ];

        let resp = ollama_client::chat_with_fallback(&cfg, &messages, &opts).await?;
        let Some(json_slice) = strip_thinking_and_extract_json(&resp.content) else {
            feedback = "\nCORRECTION : réponds strictement par un objet JSON valide.".to_string();
            continue;
        };
        let Ok(payload) = serde_json::from_str::<LlmOutreachPayload>(json_slice) else {
            feedback = "\nCORRECTION : JSON illisible, retourne uniquement {\"subject\":\"...\",\"body\":\"...\"}.".to_string();
            continue;
        };

        let subject = payload
            .subject
            .trim()
            .trim_start_matches("Objet :")
            .trim_start_matches("Objet:")
            .trim_start_matches("Subject:")
            .trim()
            .to_string();
        let body = payload.body.trim().to_string();

        match verify_outreach_draft(&subject, &body) {
            Ok(()) => {
                return Ok(OutreachDraft {
                    subject,
                    body,
                    model_used: resp.model,
                    used_fallback: resp.used_fallback,
                });
            }
            Err(violations) => {
                eprintln!(
                    "[drafting] Tentative {} rejetée par le vérificateur déterministe : {}",
                    attempt,
                    violations.join(" ; ")
                );
                feedback = format!(
                    "\nCORRECTIONS OBLIGATOIRES (tentative précédente rejetée) : {}",
                    violations.join(" ; ")
                );
            }
        }
    }

    Err("Le brouillon généré n'a pas satisfait les contrôles déterministes anti-AI slop / longueur après 2 tentatives.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outreach_verifier_accepts_clean_draft_and_rejects_slop_placeholders_and_length() {
        let valid_subject = "Candidature spontanée — Analyste SOC et IAM";
        let valid_body = "Bonjour,\n\n\
            Je vous écris au sujet des activités de sécurité opérationnelle et de gestion des accès \
            au sein de NordSecure. Diplômé en sécurité informatique avec une expérience pratique en \
            soutien TI de niveau 2 et administration Active Directory, je souhaite contribuer à vos \
            opérations quotidiennes de surveillance et de durcissement.\n\n\
            Au cours de mes expériences récentes, j'ai assuré la gestion des identités sur Active \
            Directory et Microsoft Entra ID, le triage initial d'incidents de sécurité ainsi que \
            l'automatisation de tâches d'administration en PowerShell et Python. J'ai également \
            développé des outils d'analyse de journaux et de veille technique en Rust.\n\n\
            Je joins mon CV pour plus de détails. Seriez-vous disponible pour un bref échange de \
            quinze minutes cette semaine afin de discuter de vos besoins actuels.\n\n\
            Cordialement,";

        let wc = count_words(valid_body);
        assert!(
            (MIN_BODY_WORDS..=MAX_BODY_WORDS).contains(&wc),
            "word count = {}",
            wc
        );
        assert!(
            verify_outreach_draft(valid_subject, valid_body).is_ok(),
            "brouillon propre attendu valide : {:?}",
            verify_outreach_draft(valid_subject, valid_body)
        );

        // 1. Cliché AI slop + placeholder + point d'exclamation + 2 tirets cadratins
        let bad_body = format!(
            "J'espère que ce courriel vous trouve bien! Je suis passionné par la cybersécurité — \
             un véritable levier — pour [à compléter : entreprise]. {}",
            valid_body
        );
        let errs = verify_outreach_draft(valid_subject, &bad_body).unwrap_err();
        let joined = errs.join(" | ");
        assert!(joined.contains("Point d'exclamation"));
        assert!(joined.contains("tirets cadratins"));
        assert!(joined.contains("Placeholder"));
        assert!(joined.contains("Cliché AI slop"));

        // 2. Trop court (< 80 mots)
        let short_errs =
            verify_outreach_draft("Candidature SOC", "Bonjour, voici mon CV.").unwrap_err();
        assert!(short_errs.iter().any(|e| e.contains("hors plage")));
    }

    #[test]
    fn profile_highlights_formatter_includes_graduation_projects_and_field_experience() {
        let h = ProfileHighlights {
            education_highlight: "Baccalauréat cybersécurité (fin < 1 an)".to_string(),
            personal_projects: vec!["Orchestrateur multi-agents local en Rust".to_string()],
            field_experience: "Soutien TI, Active Directory / Entra ID".to_string(),
            target_roles: vec!["Analyste SOC junior".to_string()],
            availability: "Grand Montréal".to_string(),
        };
        let block = format_highlights_block(&h);
        assert!(block.contains("fin < 1 an"));
        assert!(block.contains("Orchestrateur multi-agents local en Rust"));
        assert!(block.contains("Active Directory / Entra ID"));
    }
}
