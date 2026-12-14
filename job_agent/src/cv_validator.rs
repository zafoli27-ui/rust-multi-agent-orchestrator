//! Validation factuelle déterministe des CV / lettres contre `cv_master.json`
//! et inspection structurelle post-compilation des PDF générés par Typst
//! (en-tête `%PDF-`, `%%EOF`, nombre de pages / débordement, texte extractible ATS et rubriques).

use crate::pdf_gen::{CvData, LettreData};
use chrono::{Datelike, Local, NaiveDate};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

/// Certifications connues surveillées pour empêcher toute hallucination ou extrapolation non sourcée.
const KNOWN_CERTIFICATIONS: &[&str] = &[
    "CISSP",
    "CISM",
    "CISA",
    "OSCP",
    "OSCE",
    "Security+",
    "CompTIA Security+",
    "Network+",
    "CompTIA Network+",
    "CySA+",
    "PenTest+",
    "CEH",
    "CCNA",
    "CCNP",
    "CCIE",
    "AWS Certified",
    "AWS Solutions Architect",
    "AZ-500",
    "AZ-900",
    "SC-200",
    "SC-300",
    "SC-900",
    "Google Cloud Certified",
    "IBM",
    "Fortinet NSE",
    "NSE 4",
    "NSE 5",
    "Splunk Certified",
    "GIAC",
    "GSEC",
    "GCIH",
    "GCIA",
    "ISO 27001 Lead",
    "ITIL",
    "PMP",
    "CKA",
    "CKAD",
    "RHCSA",
    "RHCE",
    "LPIC",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub violations: Vec<String>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn summary(&self) -> String {
        self.violations.join(" ; ")
    }
}

#[derive(Debug, Clone)]
pub struct PdfInspection {
    pub size_bytes: u64,
    pub page_count: usize,
    pub extracted_text: String,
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
            'ñ' => 'n',
            'ý' | 'ÿ' => 'y',
            '–' | '—' => '-',
            '’' | '‘' => '\'',
            _ => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Variantes légitimes (FR/EN) pour une même rubrique ATS attendue dans un CV.
#[derive(Debug, Clone, Copy)]
pub struct HeadingGroup<'a> {
    pub label: &'a str,
    pub aliases: &'a [&'a str],
}

/// Rubriques ATS attendues pour un CV selon sa langue (`fr` ou `en`), avec variantes légitimes.
pub fn expected_cv_heading_groups(langue: &str) -> Vec<HeadingGroup<'static>> {
    if langue.eq_ignore_ascii_case("en") {
        vec![
            HeadingGroup {
                label: "PROFESSIONAL SUMMARY",
                aliases: &["PROFESSIONAL SUMMARY", "SUMMARY", "PROFILE"],
            },
            HeadingGroup {
                label: "TECHNICAL SKILLS",
                aliases: &["TECHNICAL SKILLS", "SKILLS", "CORE COMPETENCIES"],
            },
            HeadingGroup {
                label: "PROFESSIONAL EXPERIENCE",
                aliases: &["PROFESSIONAL EXPERIENCE", "EXPERIENCE", "WORK EXPERIENCE"],
            },
            HeadingGroup {
                label: "EDUCATION",
                aliases: &["EDUCATION", "ACADEMIC BACKGROUND"],
            },
        ]
    } else {
        vec![
            HeadingGroup {
                label: "RÉSUMÉ PROFESSIONNEL",
                aliases: &[
                    "RÉSUMÉ PROFESSIONNEL",
                    "PROFIL",
                    "PROFIL PROFESSIONNEL",
                    "RÉSUMÉ",
                ],
            },
            HeadingGroup {
                label: "COMPÉTENCES TECHNIQUES",
                aliases: &["COMPÉTENCES TECHNIQUES", "COMPÉTENCES"],
            },
            HeadingGroup {
                label: "EXPÉRIENCE PROFESSIONNELLE",
                aliases: &[
                    "EXPÉRIENCE PROFESSIONNELLE",
                    "EXPÉRIENCES PROFESSIONNELLES",
                    "EXPÉRIENCE",
                ],
            },
            HeadingGroup {
                label: "FORMATION",
                aliases: &["FORMATION", "FORMATIONS", "ÉDUCATION"],
            },
        ]
    }
}

fn master_corpus_lower(master: &CvData) -> String {
    serde_json::to_string(master)
        .unwrap_or_default()
        .to_lowercase()
}

/// Vérifie si une certification précise apparaît comme mot/expression autonome dans `text`.
fn text_mentions_cert(text: &str, cert: &str) -> bool {
    let escaped = regex::escape(cert);
    let pattern = format!(r"(?i)(?:^|[^A-Za-z0-9_]){}(?:$|[^A-Za-z0-9_])", escaped);
    Regex::new(&pattern)
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

/// Retourne toutes les certifications connues mentionnées dans `text` mais absentes de `master`.
pub fn find_unsourced_certifications(text: &str, master: &CvData) -> Vec<String> {
    let master_raw = master_corpus_lower(master);
    let mut found = Vec::new();
    for &cert in KNOWN_CERTIFICATIONS {
        if !text_mentions_cert(&master_raw, cert) && text_mentions_cert(text, cert) {
            found.push(cert.to_string());
        }
    }
    found
}

/// Valide un CV généré (`CvData`) contre la source maître (`cv_master.json`).
/// Rejette tout ajout de compétence, employeur, poste, diplôme, date ou certification non sourcée.
pub fn validate_cv_against_master(cv: &CvData, master: &CvData) -> ValidationReport {
    let mut violations = Vec::new();

    if normalize_cmp(&cv.identite.nom) != normalize_cmp(&master.identite.nom) {
        violations.push(format!(
            "Identité modifiée : '{}' diffère de cv_master ('{}')",
            cv.identite.nom, master.identite.nom
        ));
    }

    // 1. Vérification stricte des compétences
    let master_skills: HashSet<String> = master
        .competences
        .iter()
        .flat_map(|c| c.elements.iter())
        .map(|e| normalize_cmp(e))
        .collect();
    for cat in &cv.competences {
        for el in &cat.elements {
            if !master_skills.contains(&normalize_cmp(el)) {
                violations.push(format!("Compétence absente de cv_master.json : '{}'", el));
            }
        }
    }

    // 2. Vérification stricte des expériences (employeur, intitulé, dates)
    let master_exps: HashSet<(String, String, String)> = master
        .experiences
        .iter()
        .map(|e| {
            (
                normalize_cmp(&e.entreprise),
                normalize_cmp(&e.poste),
                normalize_cmp(&e.dates),
            )
        })
        .collect();
    for exp in &cv.experiences {
        let key = (
            normalize_cmp(&exp.entreprise),
            normalize_cmp(&exp.poste),
            normalize_cmp(&exp.dates),
        );
        if !master_exps.contains(&key) {
            violations.push(format!(
                "Expérience non sourcée ou dates/intitulé altérés : '{}' @ '{}' ({})",
                exp.poste, exp.entreprise, exp.dates
            ));
        }
    }

    // 3. Vérification stricte des formations (diplôme, établissement, dates)
    let master_edu: HashSet<(String, String, String)> = master
        .formations
        .iter()
        .map(|f| {
            (
                normalize_cmp(&f.diplome),
                normalize_cmp(&f.etablissement),
                normalize_cmp(&f.dates),
            )
        })
        .collect();
    for form in &cv.formations {
        let key = (
            normalize_cmp(&form.diplome),
            normalize_cmp(&form.etablissement),
            normalize_cmp(&form.dates),
        );
        if !master_edu.contains(&key) {
            violations.push(format!(
                "Formation non sourcée ou dates altérées : '{}' — '{}' ({})",
                form.diplome, form.etablissement, form.dates
            ));
        }
    }

    // 4. Détection de toute certification absente de cv_master dans les champs textuels libres
    let free_text = format!(
        "{}\n{}\n{}",
        cv.identite.titre,
        cv.resume,
        cv.informations.join("\n")
    );
    for cert in find_unsourced_certifications(&free_text, master) {
        violations.push(format!(
            "Certification non sourcée dans le CV (absente de cv_master.json) : '{}'",
            cert
        ));
    }

    ValidationReport { violations }
}

/// Clichés IA et formules creuses interdits (alignés sur `rx-node/skills/cv-review`
/// et `rx-node/skills/outreach-email`).
const AI_SLOP_CLICHES: &[&str] = &[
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
    "n'hésitez surtout pas",
    "me permet de vous soumettre ma candidature",
    "résultats exceptionnels",
    "maîtrise parfaite",
    "i hope this email finds you well",
    "keen interest",
    "passionate about",
    "cutting-edge",
    "dynamic and results-driven",
    "proven track record",
    "leverage my skills",
    "game-changer",
    "thrilled to",
];

/// Retourne les clichés AI slop repérés dans `text` (comparaison normalisée sans casse ni accents).
pub fn find_ai_slop_cliches(text: &str) -> Vec<&'static str> {
    let norm = normalize_cmp(text);
    AI_SLOP_CLICHES
        .iter()
        .copied()
        .filter(|cliche| {
            let nc = normalize_cmp(cliche);
            !nc.is_empty() && norm.contains(&nc)
        })
        .collect()
}

fn parse_month_token(token: &str) -> Option<u32> {
    let t = normalize_cmp(token);
    let t = t.trim_end_matches('.');
    match t {
        "janvier" | "janv" | "jan" | "january" => Some(1),
        "fevrier" | "fev" | "february" | "feb" => Some(2),
        "mars" | "mar" | "march" => Some(3),
        "avril" | "avr" | "april" | "apr" => Some(4),
        "mai" | "may" => Some(5),
        "juin" | "jun" | "june" => Some(6),
        "juillet" | "juil" | "jul" | "july" => Some(7),
        "aout" | "august" | "aug" => Some(8),
        "septembre" | "sept" | "sep" | "september" => Some(9),
        "octobre" | "oct" | "october" => Some(10),
        "novembre" | "nov" | "november" => Some(11),
        "decembre" | "dec" | "december" => Some(12),
        _ => None,
    }
}

/// Extrait `(année, mois)` de fin d'une chaîne de dates d'expérience (ex. `"Mai 2026 – Août 2026"`,
/// `"2024 - 2025"`, `"2025-09 à 2026-08"`). Retourne `None` si l'expérience est en cours
/// (`présent`, `present`, `actuel`, `en cours`, `current`) ou non parsable.
pub fn parse_experience_end_ym(dates: &str) -> Option<(i32, u32)> {
    let norm = normalize_cmp(dates);
    if norm.is_empty() {
        return None;
    }
    let end_part = norm
        .split(['-', '–', '—'])
        .next_back()
        .unwrap_or(&norm)
        .trim();
    if [
        "present",
        "actuel",
        "actuelle",
        "en cours",
        "current",
        "aujourd'hui",
        "now",
    ]
    .iter()
    .any(|kw| end_part.contains(kw))
    {
        return None;
    }

    static RE_ISO_YM: OnceLock<Regex> = OnceLock::new();
    let re_iso = RE_ISO_YM.get_or_init(|| {
        Regex::new(r"\b(19\d{2}|20\d{2})[/\-](0?[1-9]|1[0-2])\b").expect("regex iso ym")
    });
    if let Some(cap) = re_iso.captures(end_part)
        && let (Some(y), Some(m)) = (
            cap.get(1).and_then(|v| v.as_str().parse::<i32>().ok()),
            cap.get(2).and_then(|v| v.as_str().parse::<u32>().ok()),
        )
    {
        return Some((y, m));
    }

    static RE_YEAR: OnceLock<Regex> = OnceLock::new();
    let re_year = RE_YEAR.get_or_init(|| Regex::new(r"\b(19\d{2}|20\d{2})\b").expect("regex year"));
    let year = re_year
        .captures_iter(end_part)
        .last()
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<i32>().ok())?;

    let month = end_part
        .split(|c: char| !c.is_alphabetic())
        .find_map(parse_month_token)
        .unwrap_or(12);
    Some((year, month))
}

/// Indique si une expérience est strictement terminée par rapport à `today` (mois de fin < mois courant).
pub fn is_experience_ended(dates: &str, today: NaiveDate) -> bool {
    let Some((end_y, end_m)) = parse_experience_end_ym(dates) else {
        return false;
    };
    (end_y, end_m) < (today.year(), today.month())
}

/// Construit le bloc chronologique vérifié injecté dans les prompts CV et Lettre
/// pour imposer le passé sur toute expérience terminée avant `today`.
pub fn build_temporal_timeline_prompt(master: &CvData, today: NaiveDate) -> String {
    let mut lines = vec![format!(
        "Date du jour : {} (YYYY-MM-DD). Toute expérience terminée avant cette date DOIT être rédigée au PASSÉ (jamais au présent).",
        today.format("%Y-%m-%d")
    )];
    for exp in &master.experiences {
        let ended = is_experience_ended(&exp.dates, today);
        let status = if ended {
            "TERMINÉE — PASSÉ OBLIGATOIRE"
        } else {
            "EN COURS — présent autorisé"
        };
        lines.push(format!(
            "- {} @ {} ({}) => [{}]",
            exp.poste, exp.entreprise, exp.dates, status
        ));
    }
    lines.join("\n")
}

fn extract_years(text: &str) -> HashSet<String> {
    static RE_YEAR: OnceLock<Regex> = OnceLock::new();
    let re = RE_YEAR.get_or_init(|| Regex::new(r"\b(19\d{2}|20\d{2})\b").expect("regex année"));
    re.captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect()
}

/// Valide une lettre de motivation (`LettreData`) contre la source maître (`cv_master.json`)
/// à la date du jour locale.
pub fn validate_letter_against_master(
    letter: &LettreData,
    master: &CvData,
    target_company: &str,
) -> ValidationReport {
    validate_letter_against_master_on_date(
        letter,
        master,
        target_company,
        Local::now().date_naive(),
    )
}

/// Valide une lettre de motivation (`LettreData`) contre la source maître (`cv_master.json`)
/// à une date de référence explicite `today`.
/// Signale toute certification absente de `cv_master.json`, année non sourcée, employeur inventé
/// ou formulation au présent pour une expérience déjà terminée avant `today`.
pub fn validate_letter_against_master_on_date(
    letter: &LettreData,
    master: &CvData,
    target_company: &str,
    today: NaiveDate,
) -> ValidationReport {
    let mut violations = Vec::new();

    if normalize_cmp(&letter.identite.nom) != normalize_cmp(&master.identite.nom) {
        violations.push(format!(
            "Identité de lettre modifiée : '{}' diffère de cv_master ('{}')",
            letter.identite.nom, master.identite.nom
        ));
    }

    if letter.objet.trim().is_empty() {
        violations.push("Objet de la lettre vide".to_string());
    }
    if letter.paragraphes.is_empty() {
        violations.push("Aucun paragraphe dans la lettre".to_string());
    }

    let body = format!("{}\n{}", letter.objet, letter.paragraphes.join("\n"));

    // 1. Certifications non sourcées (y compris « vise CISSP / Security+ »)
    for cert in find_unsourced_certifications(&body, master) {
        violations.push(format!(
            "Certification non sourcée dans la lettre (absente de cv_master.json) : '{}'",
            cert
        ));
    }

    // 2. Années non présentes dans cv_master.json (en tolérant l'année de la date de lettre)
    let mut allowed_years = extract_years(&master_corpus_lower(master));
    allowed_years.extend(extract_years(&letter.date));
    for year in extract_years(&body) {
        if !allowed_years.contains(&year) {
            violations.push(format!(
                "Date/année absente de cv_master.json citée dans la lettre : '{}'",
                year
            ));
        }
    }

    // 3. Employeurs cités après « chez <NomPropre> » absents de cv_master et de l'entreprise cible
    static RE_CHEZ: OnceLock<Regex> = OnceLock::new();
    let re_chez = RE_CHEZ.get_or_init(|| {
        Regex::new(r"(?i)\bchez\s+([A-ZÀ-ÖØ-Þ][A-Za-zÀ-ÖØ-öø-ÿ0-9&\.-]+(?:\s+[A-ZÀ-ÖØ-Þ][A-Za-zÀ-ÖØ-öø-ÿ0-9&\.-]+){0,3})")
            .expect("regex chez")
    });
    let mut allowed_orgs: Vec<String> = master
        .experiences
        .iter()
        .map(|e| normalize_cmp(&e.entreprise))
        .collect();
    for f in &master.formations {
        allowed_orgs.push(normalize_cmp(&f.etablissement));
    }
    if !target_company.trim().is_empty() {
        allowed_orgs.push(normalize_cmp(target_company));
    }
    if !letter.entreprise.trim().is_empty() {
        allowed_orgs.push(normalize_cmp(&letter.entreprise));
    }

    for cap in re_chez.captures_iter(&body) {
        let Some(org_match) = cap.get(1) else {
            continue;
        };
        let candidate_raw = org_match.as_str().trim_end_matches('.');
        let candidate = normalize_cmp(candidate_raw);
        if candidate.len() < 3 {
            continue;
        }
        let known = allowed_orgs
            .iter()
            .any(|o| !o.is_empty() && (o.contains(&candidate) || candidate.contains(o)));
        if !known {
            violations.push(format!(
                "Employeur ou organisation non sourcé(e) dans la lettre : '{}'",
                candidate_raw
            ));
        }
    }

    // 4. Cohérence temporelle : interdit le présent pour une expérience déjà terminée avant `today`
    let norm_body = normalize_cmp(&body);
    let any_ongoing = master
        .experiences
        .iter()
        .any(|e| !is_experience_ended(&e.dates, today));
    for exp in &master.experiences {
        if !is_experience_ended(&exp.dates, today) {
            continue;
        }
        let comp = normalize_cmp(&exp.entreprise);
        if comp.len() < 3 {
            continue;
        }
        let present_patterns = [
            format!("actuellement chez {}", comp),
            format!("je travaille chez {}", comp),
            format!("j'occupe actuellement un poste chez {}", comp),
            format!("mon poste actuel chez {}", comp),
            format!("currently working at {}", comp),
            format!("currently employed at {}", comp),
            format!("my current role at {}", comp),
        ];
        if present_patterns.iter().any(|p| norm_body.contains(p)) {
            violations.push(format!(
                "Incohérence temporelle : expérience terminée ('{}', {}) évoquée au présent",
                exp.entreprise, exp.dates
            ));
        }
    }
    if !any_ongoing
        && !master.experiences.is_empty()
        && [
            "j'occupe actuellement le poste",
            "dans mon poste actuel",
            "in my current role",
        ]
        .iter()
        .any(|p| norm_body.contains(p))
    {
        violations.push(
            "Incohérence temporelle : référence à un « poste actuel » alors que toutes les expériences de cv_master.json sont terminées".to_string(),
        );
    }

    ValidationReport { violations }
}

/// Compte les pages réelles d'un PDF à partir du dictionnaire `/Pages` (`/Count N`)
/// et des objets `/Type /Page`.
fn count_pdf_pages(raw_latin1: &str) -> usize {
    static RE_PAGES_COUNT: OnceLock<Regex> = OnceLock::new();
    let re_pages_count = RE_PAGES_COUNT.get_or_init(|| {
        Regex::new(r"/Type\s*/Pages\b[^>]*?/Count\s+(\d+)|/Count\s+(\d+)[^>]*?/Type\s*/Pages\b")
            .expect("regex pages count")
    });

    let mut max_declared = 0usize;
    for cap in re_pages_count.captures_iter(raw_latin1) {
        let val = cap
            .get(1)
            .or_else(|| cap.get(2))
            .and_then(|m| m.as_str().parse::<usize>().ok())
            .unwrap_or(0);
        if val > max_declared {
            max_declared = val;
        }
    }
    if max_declared > 0 {
        return max_declared;
    }

    static RE_SINGLE_PAGE: OnceLock<Regex> = OnceLock::new();
    let re_page = RE_SINGLE_PAGE
        .get_or_init(|| Regex::new(r"/Type\s*/Page(?:\b|[^sA-Za-z])").expect("regex page"));
    re_page.find_iter(raw_latin1).count()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_valid_zlib_header(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | (flg as u16)).is_multiple_of(31)
}

fn parse_stream_length(header_str: &str, obj_by_id: &HashMap<usize, Vec<u8>>) -> Option<usize> {
    static RE_LEN_REF: OnceLock<Regex> = OnceLock::new();
    let re_len_ref =
        RE_LEN_REF.get_or_init(|| Regex::new(r"/Length\s+(\d+)\s+0\s+R\b").expect("regex len ref"));
    if let Some(cap) = re_len_ref.captures(header_str)
        && let Some(ref_id) = cap.get(1).and_then(|m| m.as_str().parse::<usize>().ok())
        && let Some(target_bytes) = obj_by_id.get(&ref_id)
    {
        let s = String::from_utf8_lossy(target_bytes);
        if let Some(n) = s
            .split_whitespace()
            .next()
            .and_then(|t| t.parse::<usize>().ok())
        {
            return Some(n);
        }
    }

    static RE_LEN_DIRECT: OnceLock<Regex> = OnceLock::new();
    let re_len_direct = RE_LEN_DIRECT
        .get_or_init(|| Regex::new(r"/Length\s+(\d+)(?:\s|$|/|>)").expect("regex len direct"));
    re_len_direct
        .captures(header_str)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
}

fn try_inflate_stream(raw_stream: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(raw_stream);
    let mut out = Vec::new();
    let res = decoder.read_to_end(&mut out);
    if !out.is_empty() && (res.is_ok() || out.len() >= 8) {
        return Some(out);
    }

    // Repli raw deflate si un flux FlateDecode omet l'en-tête zlib 2 octets
    let mut raw_dec = DeflateDecoder::new(raw_stream);
    let mut raw_out = Vec::new();
    if raw_dec.read_to_end(&mut raw_out).is_ok() && !raw_out.is_empty() {
        return Some(raw_out);
    }
    None
}

fn extract_stream_bytes(obj_bytes: &[u8], obj_by_id: &HashMap<usize, Vec<u8>>) -> Option<Vec<u8>> {
    let stream_pos = find_subslice(obj_bytes, b"stream")?;
    let header_str: String = obj_bytes[..stream_pos].iter().map(|&b| b as char).collect();
    let declared_flate = header_str.contains("/FlateDecode");

    let mut start = stream_pos + b"stream".len();
    if obj_bytes.get(start) == Some(&b'\r') {
        start += 1;
    }
    if obj_bytes.get(start) == Some(&b'\n') {
        start += 1;
    }
    let rest = obj_bytes.get(start..)?;

    // Utilise `/Length N` exact lorsqu'il est valide afin de ne JAMAIS tronquer un octet
    // binaire final `0x0A` / `0x0D` appartenant à la somme de contrôle Adler-32 de zlib.
    let raw_stream = if let Some(len) = parse_stream_length(&header_str, obj_by_id)
        && len > 0
        && len <= rest.len()
    {
        &rest[..len]
    } else {
        let end_rel = find_subslice(rest, b"endstream")?;
        let mut s = &rest[..end_rel];
        // Retire au maximum UN saut de ligne EOL immédiatement avant `endstream` (PDF 1.7 §7.3.8.1)
        if let Some(stripped) = s.strip_suffix(b"\r\n") {
            s = stripped;
        } else if let Some(stripped) = s.strip_suffix(b"\n").or_else(|| s.strip_suffix(b"\r")) {
            s = stripped;
        }
        s
    };

    if declared_flate || is_valid_zlib_header(raw_stream) {
        if let Some(decompressed) = try_inflate_stream(raw_stream) {
            return Some(decompressed);
        }
        // Si un octet EOL supplémentaire a été capturé, tente sans retirer plus d'un EOL
        if let Some(trimmed) = raw_stream
            .strip_suffix(b"\r\n")
            .or_else(|| raw_stream.strip_suffix(b"\n"))
            .or_else(|| raw_stream.strip_suffix(b"\r"))
            && let Some(decompressed) = try_inflate_stream(trimmed)
        {
            return Some(decompressed);
        }
    }
    Some(raw_stream.to_vec())
}

/// Décompresse les objets embarqués dans un flux PDF 1.5+ `/Type /ObjStm` (`/N`, `/First`).
fn unpack_objstm_objects(
    body: &[u8],
    obj_by_id: &HashMap<usize, Vec<u8>>,
) -> Vec<(usize, Vec<u8>)> {
    let header_end = find_subslice(body, b"stream").unwrap_or(body.len());
    let header_str: String = body[..header_end].iter().map(|&b| b as char).collect();
    if !header_str.contains("/ObjStm") {
        return Vec::new();
    }

    static RE_N: OnceLock<Regex> = OnceLock::new();
    static RE_FIRST: OnceLock<Regex> = OnceLock::new();
    let re_n = RE_N.get_or_init(|| Regex::new(r"/N\s+(\d+)").expect("regex objstm N"));
    let re_first =
        RE_FIRST.get_or_init(|| Regex::new(r"/First\s+(\d+)").expect("regex objstm First"));

    let Some(n) = re_n
        .captures(&header_str)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
    else {
        return Vec::new();
    };
    let Some(first) = re_first
        .captures(&header_str)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok())
    else {
        return Vec::new();
    };

    let Some(stream) = extract_stream_bytes(body, obj_by_id) else {
        return Vec::new();
    };
    if first > stream.len() {
        return Vec::new();
    }

    let index_str = String::from_utf8_lossy(&stream[..first]);
    let nums: Vec<usize> = index_str
        .split_whitespace()
        .filter_map(|t| t.parse::<usize>().ok())
        .collect();
    let pairs: Vec<(usize, usize)> = nums
        .as_chunks::<2>()
        .0
        .iter()
        .take(n)
        .map(|c| (c[0], c[1]))
        .collect();

    let mut out = Vec::with_capacity(pairs.len());
    for (idx, &(embedded_id, rel_off)) in pairs.iter().enumerate() {
        let start = first.saturating_add(rel_off);
        let end = pairs
            .get(idx + 1)
            .map(|&(_, next_off)| first.saturating_add(next_off))
            .unwrap_or(stream.len())
            .min(stream.len());
        if start < end {
            out.push((embedded_id, stream[start..end].to_vec()));
        }
    }
    out
}

fn decode_utf16be_hex(hex: &str) -> String {
    let clean: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() < 2 || !clean.len().is_multiple_of(2) {
        return String::new();
    }
    let bytes: Vec<u8> = (0..clean.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect();
    if bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        bytes.into_iter().map(|b| b as char).collect()
    }
}

fn parse_tounicode_cmap(cmap_text: &str) -> HashMap<u16, String> {
    let mut map = HashMap::new();

    static RE_BFCHAR_BLOCK: OnceLock<Regex> = OnceLock::new();
    let re_bfchar_block = RE_BFCHAR_BLOCK
        .get_or_init(|| Regex::new(r"(?s)beginbfchar(.*?)endbfchar").expect("regex bfchar block"));
    static RE_PAIR: OnceLock<Regex> = OnceLock::new();
    let re_pair = RE_PAIR
        .get_or_init(|| Regex::new(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>").expect("regex pair"));

    for block in re_bfchar_block.captures_iter(cmap_text) {
        if let Some(inner) = block.get(1) {
            for pair in re_pair.captures_iter(inner.as_str()) {
                if let (Some(src), Some(dst)) = (pair.get(1), pair.get(2))
                    && let Ok(code) = u16::from_str_radix(src.as_str(), 16)
                {
                    map.insert(code, decode_utf16be_hex(dst.as_str()));
                }
            }
        }
    }

    static RE_BFRANGE_BLOCK: OnceLock<Regex> = OnceLock::new();
    let re_bfrange_block = RE_BFRANGE_BLOCK
        .get_or_init(|| Regex::new(r"(?s)beginbfrange(.*?)endbfrange").expect("regex bfrange"));
    static RE_RANGE_SCALAR: OnceLock<Regex> = OnceLock::new();
    let re_range_scalar = RE_RANGE_SCALAR.get_or_init(|| {
        Regex::new(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>").expect("regex range")
    });
    static RE_RANGE_ARRAY: OnceLock<Regex> = OnceLock::new();
    let re_range_array = RE_RANGE_ARRAY.get_or_init(|| {
        Regex::new(r"(?s)<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*\[(.*?)\]").expect("regex arr range")
    });
    static RE_HEX_TOKEN: OnceLock<Regex> = OnceLock::new();
    let re_hex_token =
        RE_HEX_TOKEN.get_or_init(|| Regex::new(r"<([0-9A-Fa-f]+)>").expect("regex hex token"));

    for block in re_bfrange_block.captures_iter(cmap_text) {
        if let Some(inner) = block.get(1) {
            let block_str = inner.as_str();
            for r in re_range_scalar.captures_iter(block_str) {
                if let (Some(a), Some(b), Some(dst)) = (r.get(1), r.get(2), r.get(3))
                    && let (Ok(start), Ok(end)) = (
                        u16::from_str_radix(a.as_str(), 16),
                        u16::from_str_radix(b.as_str(), 16),
                    )
                    && end >= start
                {
                    let dst_hex = dst.as_str();
                    let span = (end - start).min(4096);
                    if let Ok(base) = u32::from_str_radix(dst_hex, 16)
                        && dst_hex.len() <= 4
                    {
                        for offset in 0..=span {
                            if let Some(ch) = char::from_u32(base + (offset as u32)) {
                                map.insert(start + offset, ch.to_string());
                            }
                        }
                    } else if dst_hex.len() >= 4 && dst_hex.len().is_multiple_of(4) {
                        // Séquence UTF-16BE multi-unités (incrémente la dernière unité u16, PDF 1.7 §9.10.3)
                        let base_units: Vec<u16> = (0..dst_hex.len())
                            .step_by(4)
                            .filter_map(|k| u16::from_str_radix(&dst_hex[k..k + 4], 16).ok())
                            .collect();
                        if let Some((&last_unit, prefix)) = base_units.split_last() {
                            for offset in 0..=span {
                                let mut units = prefix.to_vec();
                                units.push(last_unit.wrapping_add(offset));
                                let decoded = String::from_utf16_lossy(&units);
                                if !decoded.is_empty() {
                                    map.insert(start + offset, decoded);
                                }
                            }
                        }
                    } else {
                        let decoded = decode_utf16be_hex(dst_hex);
                        if !decoded.is_empty() {
                            map.insert(start, decoded);
                        }
                    }
                }
            }
            for r in re_range_array.captures_iter(block_str) {
                if let (Some(a), Some(b), Some(arr)) = (r.get(1), r.get(2), r.get(3))
                    && let (Ok(start), Ok(end)) = (
                        u16::from_str_radix(a.as_str(), 16),
                        u16::from_str_radix(b.as_str(), 16),
                    )
                {
                    for (idx, tok) in re_hex_token.captures_iter(arr.as_str()).enumerate() {
                        let code = start.saturating_add(idx as u16);
                        if code > end {
                            break;
                        }
                        if let Some(dst) = tok.get(1) {
                            map.insert(code, decode_utf16be_hex(dst.as_str()));
                        }
                    }
                }
            }
        }
    }

    map
}

/// Décode les séquences d'échappement d'une chaîne littérale PDF `(...)`.
fn decode_pdf_literal_bytes(bytes: &[u8], start_after_open_paren: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut i = start_after_open_paren;
    let mut depth = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'(' => out.push(b'('),
                b')' => out.push(b')'),
                b'\\' => out.push(b'\\'),
                b'\r' => {
                    if bytes.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                }
                b'\n' => {}
                d @ b'0'..=b'7' => {
                    let mut val = (d - b'0') as u16;
                    for _ in 0..2 {
                        if let Some(&next) = bytes.get(i + 1)
                            && (b'0'..=b'7').contains(&next)
                        {
                            i += 1;
                            val = (val * 8) + (next - b'0') as u16;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xFF) as u8);
                }
                other => out.push(other),
            }
            i += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b')' {
            depth -= 1;
            if depth == 0 {
                return (out, i + 1);
            }
            out.push(b);
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }

    (out, i)
}

fn decode_glyph_bytes(raw_bytes: &[u8], cmap: Option<&HashMap<u16, String>>) -> String {
    if let Some(map) = cmap {
        if raw_bytes.len() >= 2 && raw_bytes.len().is_multiple_of(2) {
            let mut s = String::new();
            let mut matched_any = false;
            for pair in raw_bytes.as_chunks::<2>().0 {
                let cid = u16::from_be_bytes(*pair);
                if let Some(txt) = map.get(&cid) {
                    s.push_str(txt);
                    matched_any = true;
                }
            }
            if matched_any {
                return s;
            }
        }
        let mut s = String::new();
        for &b in raw_bytes {
            if let Some(txt) = map.get(&(b as u16)) {
                s.push_str(txt);
            }
        }
        if !s.is_empty() {
            return s;
        }
    }

    // Repli UTF-16BE avec BOM (0xFE 0xFF) si une chaîne PDF est encodée directement en Unicode
    if raw_bytes.len() >= 4
        && raw_bytes.starts_with(&[0xFE, 0xFF])
        && raw_bytes.len().is_multiple_of(2)
    {
        let u16s: Vec<u16> = raw_bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        let decoded = String::from_utf16_lossy(&u16s);
        if !decoded.trim().is_empty() {
            return decoded;
        }
    }

    raw_bytes
        .iter()
        .filter_map(|&b| {
            if (0x20..=0x7e).contains(&b) || b >= 0xA0 || b == b'\n' || b == b'\t' {
                Some(b as char)
            } else {
                None
            }
        })
        .collect()
}

/// Vérifie qu'un nom `/FontName` dans un flux de contenu est immédiatement suivi
/// d'une taille numérique et de l'opérateur `Tf` (ex. ` 10.5 Tf`), afin d'éviter
/// que d'autres opérateurs PDF (`/GS0 gs`, `/Span << /MCID 0 >> BDC`) n'écrasent la police active.
fn is_immediate_tf_operator(ahead: &[u8]) -> bool {
    let mut k = 0usize;
    while k < ahead.len() && ahead[k].is_ascii_whitespace() {
        k += 1;
    }
    if k == 0 || k >= ahead.len() {
        return false;
    }
    if matches!(ahead[k], b'+' | b'-') {
        k += 1;
    }
    let num_start = k;
    let mut saw_digit = false;
    let mut saw_dot = false;
    while k < ahead.len() {
        match ahead[k] {
            b'0'..=b'9' => {
                saw_digit = true;
                k += 1;
            }
            b'.' if !saw_dot => {
                saw_dot = true;
                k += 1;
            }
            _ => break,
        }
    }
    if !saw_digit || k == num_start {
        return false;
    }
    let ws_start = k;
    while k < ahead.len() && ahead[k].is_ascii_whitespace() {
        k += 1;
    }
    if k == ws_start || k + 2 > ahead.len() {
        return false;
    }
    &ahead[k..k + 2] == b"Tf" && ahead.get(k + 2).is_none_or(|b| !b.is_ascii_alphanumeric())
}

fn extract_text_from_content_stream(
    stream_bytes: &[u8],
    font_cmaps: &HashMap<String, HashMap<u16, String>>,
    fallback_cmaps: &HashMap<String, HashMap<u16, String>>,
) -> String {
    let mut out = String::new();
    let mut current_font: Option<String> = None;
    let mut i = 0usize;
    let mut in_bt = false;

    while i < stream_bytes.len() {
        // Détection BT / ET
        if !in_bt
            && stream_bytes[i..].starts_with(b"BT")
            && (i == 0 || !stream_bytes[i - 1].is_ascii_alphanumeric())
            && stream_bytes
                .get(i + 2)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            in_bt = true;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            i += 2;
            continue;
        }
        if in_bt
            && stream_bytes[i..].starts_with(b"ET")
            && (i == 0 || !stream_bytes[i - 1].is_ascii_alphanumeric())
            && stream_bytes
                .get(i + 2)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            in_bt = false;
            out.push(' ');
            i += 2;
            continue;
        }

        if !in_bt {
            i += 1;
            continue;
        }

        // Ignore proprement les dictionnaires `<< ... >>` éventuels dans BT...ET
        if stream_bytes[i] == b'<' && stream_bytes.get(i + 1) == Some(&b'<') {
            i += 2;
            continue;
        }
        if stream_bytes[i] == b'>' && stream_bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            continue;
        }

        // Opérateurs de saut de ligne texte `'` / `"` / `T*`
        if matches!(stream_bytes[i], b'\'' | b'"') && !out.is_empty() && !out.ends_with([' ', '\n'])
        {
            out.push(' ');
            i += 1;
            continue;
        }

        // Changement de police strict `/f0 18.5 Tf` ou `/F_1 12 Tf`
        if stream_bytes[i] == b'/' {
            let start = i + 1;
            let mut end = start;
            while end < stream_bytes.len()
                && (stream_bytes[end].is_ascii_alphanumeric()
                    || matches!(stream_bytes[end], b'_' | b'-'))
            {
                end += 1;
            }
            if end > start {
                let name = String::from_utf8_lossy(&stream_bytes[start..end]).to_string();
                let lookahead_end = (end + 32).min(stream_bytes.len());
                let ahead = &stream_bytes[end..lookahead_end];
                if is_immediate_tf_operator(ahead) {
                    current_font = Some(name);
                }
            }
            i = end;
            continue;
        }

        // Chaîne littérale PDF `(...)` (Tj, TJ, ', ")
        if stream_bytes[i] == b'(' {
            let (decoded, next_i) = decode_pdf_literal_bytes(stream_bytes, i + 1);
            let cmap = current_font
                .as_deref()
                .and_then(|f| font_cmaps.get(f).or_else(|| fallback_cmaps.get(f)));
            out.push_str(&decode_glyph_bytes(&decoded, cmap));
            i = next_i;
            continue;
        }

        // Chaîne hexadécimale `<0001 0002>` (espaces autorisés + padding impair PDF 1.7 §7.3.4.3)
        if stream_bytes[i] == b'<' {
            let start = i + 1;
            let mut end = start;
            while end < stream_bytes.len() && stream_bytes[end] != b'>' {
                end += 1;
            }
            if end < stream_bytes.len() {
                let hex_str = String::from_utf8_lossy(&stream_bytes[start..end]);
                let mut clean: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                if !clean.is_empty() {
                    if !clean.len().is_multiple_of(2) {
                        clean.push('0');
                    }
                    let bytes: Vec<u8> = (0..clean.len())
                        .step_by(2)
                        .filter_map(|k| u8::from_str_radix(&clean[k..k + 2], 16).ok())
                        .collect();
                    let cmap = current_font
                        .as_deref()
                        .and_then(|f| font_cmaps.get(f).or_else(|| fallback_cmaps.get(f)));
                    out.push_str(&decode_glyph_bytes(&bytes, cmap));
                }
                i = end + 1;
                continue;
            }
        }

        i += 1;
    }

    out
}

/// Résultat interne d'indexation d'un PDF (objets directs + `/ObjStm` décompressés).
struct ParsedPdfIndex {
    objects: Vec<(usize, Vec<u8>)>,
    obj_by_id: HashMap<usize, Vec<u8>>,
    objstm_count: usize,
}

fn index_pdf_objects(raw: &[u8]) -> ParsedPdfIndex {
    static RE_OBJ_HDR: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let re_obj_hdr = RE_OBJ_HDR.get_or_init(|| {
        regex::bytes::Regex::new(r"(?m)(?:^|\s)(\d+)\s+0\s+obj\b").expect("regex obj")
    });

    let mut objects: Vec<(usize, Vec<u8>)> = Vec::new();
    let matches: Vec<(usize, usize, usize)> = re_obj_hdr
        .captures_iter(raw)
        .filter_map(|cap| {
            let full = cap.get(0)?;
            let id = std::str::from_utf8(cap.get(1)?.as_bytes())
                .ok()?
                .parse::<usize>()
                .ok()?;
            Some((id, full.end(), full.start()))
        })
        .collect();

    for (idx, &(obj_id, body_start, _)) in matches.iter().enumerate() {
        let search_end = matches
            .get(idx + 1)
            .map(|m| m.2)
            .unwrap_or(raw.len())
            .min(raw.len());
        let slice = &raw[body_start..search_end];
        let body = if let Some(end_pos) = find_subslice(slice, b"endobj") {
            &slice[..end_pos]
        } else {
            slice
        };
        objects.push((obj_id, body.to_vec()));
    }

    let mut obj_by_id: HashMap<usize, Vec<u8>> = objects.iter().cloned().collect();

    // Décompresse les éventuels flux `/Type /ObjStm` (PDF 1.5+) pour exposer les objets imbriqués
    let mut embedded_all = Vec::new();
    let mut objstm_count = 0usize;
    for (_, body) in &objects {
        let embedded = unpack_objstm_objects(body, &obj_by_id);
        if !embedded.is_empty() {
            objstm_count += 1;
            embedded_all.extend(embedded);
        }
    }
    for (eid, ebody) in embedded_all {
        obj_by_id.entry(eid).or_insert_with(|| ebody.clone());
        objects.push((eid, ebody));
    }

    ParsedPdfIndex {
        objects,
        obj_by_id,
        objstm_count,
    }
}

/// Résume la structure interne d'un PDF (nombre d'objets, `/ObjStm`, CMaps, flux `BT..ET`)
/// pour diagnostiquer précisément un échec d'extraction ATS dans les journaux (sans aucune donnée privée).
pub fn diagnose_pdf_structure(raw: &[u8]) -> String {
    let idx = index_pdf_objects(raw);
    let mut cmap_count = 0usize;
    let mut bt_stream_count = 0usize;
    let mut stream_count = 0usize;
    for (_, body) in &idx.objects {
        if let Some(stream) = extract_stream_bytes(body, &idx.obj_by_id) {
            stream_count += 1;
            if find_subslice(&stream, b"begincmap").is_some() {
                cmap_count += 1;
            }
            if find_subslice(&stream, b"BT").is_some() && find_subslice(&stream, b"ET").is_some() {
                bt_stream_count += 1;
            }
        }
    }
    format!(
        "taille={} o, objets={}, objstm={}, flux={}, cmaps={}, flux_BT_ET={}",
        raw.len(),
        idx.objects.len(),
        idx.objstm_count,
        stream_count,
        cmap_count,
        bt_stream_count
    )
}

/// Extrait le texte lisible ATS d'un fichier PDF (supporte les flux FlateDecode + ToUnicode
/// générés par Typst, `/ObjStm`, `/Contents [N 0 R M 0 R]`, chaînes `<...>` avec espaces,
/// opérateurs `TJ`/`Tj`/`'`/`"`, ainsi que les flux texte PDF non compressés).
pub fn extract_pdf_text(raw: &[u8]) -> String {
    let parsed = index_pdf_objects(raw);
    let objects = &parsed.objects;
    let obj_by_id = &parsed.obj_by_id;

    // 1. Parse toutes les tables ToUnicode CMap
    let mut cmap_by_obj: HashMap<usize, HashMap<u16, String>> = HashMap::new();
    for (obj_id, body) in objects {
        if let Some(stream) = extract_stream_bytes(body, obj_by_id) {
            let as_str = String::from_utf8_lossy(&stream);
            if as_str.contains("begincmap") {
                let parsed_cmap = parse_tounicode_cmap(&as_str);
                if !parsed_cmap.is_empty() {
                    cmap_by_obj.insert(*obj_id, parsed_cmap);
                }
            }
        }
    }

    // 2. Relie objet Police -> objet ToUnicode
    static RE_TOUNICODE: OnceLock<Regex> = OnceLock::new();
    let re_tounicode =
        RE_TOUNICODE.get_or_init(|| Regex::new(r"/ToUnicode\s+(\d+)\s+0\s+R").expect("regex"));
    let mut cmap_by_font_obj: HashMap<usize, HashMap<u16, String>> = HashMap::new();
    for (obj_id, body) in objects {
        let body_str: String = body.iter().map(|&b| b as char).collect();
        if let Some(cap) = re_tounicode.captures(&body_str)
            && let Some(cmap_id) = cap.get(1).and_then(|m| m.as_str().parse::<usize>().ok())
            && let Some(cmap) = cmap_by_obj.get(&cmap_id)
        {
            cmap_by_font_obj.insert(*obj_id, cmap.clone());
        }
    }

    // 3. Parse les dictionnaires `/Font` par objet (inline `/Font << ... >>` ET indirect `/Font M 0 R`)
    static RE_FONT_REF: OnceLock<Regex> = OnceLock::new();
    let re_font_ref = RE_FONT_REF.get_or_init(|| {
        Regex::new(r"/([A-Za-z][A-Za-z0-9_-]*)\s+(\d+)\s+0\s+R").expect("regex font ref")
    });
    static RE_INDIRECT_FONT_DICT: OnceLock<Regex> = OnceLock::new();
    let re_indirect_font_dict = RE_INDIRECT_FONT_DICT
        .get_or_init(|| Regex::new(r"/Font\s+(\d+)\s+0\s+R").expect("regex indirect font dict"));

    let parse_font_entries = |dict_str: &str, out: &mut HashMap<String, HashMap<u16, String>>| {
        for cap in re_font_ref.captures_iter(dict_str) {
            if let (Some(fname), Some(fobj)) = (
                cap.get(1).map(|x| x.as_str()),
                cap.get(2).and_then(|x| x.as_str().parse::<usize>().ok()),
            ) && let Some(cmap) = cmap_by_font_obj.get(&fobj)
            {
                out.insert(fname.to_string(), cmap.clone());
            }
        }
    };

    let parse_font_map = |body_str: &str| -> HashMap<String, HashMap<u16, String>> {
        let mut m = HashMap::new();
        if !body_str.contains("/Font") {
            return m;
        }
        parse_font_entries(body_str, &mut m);
        for cap in re_indirect_font_dict.captures_iter(body_str) {
            if let Some(font_dict_id) = cap.get(1).and_then(|x| x.as_str().parse::<usize>().ok())
                && let Some(font_dict_bytes) = obj_by_id.get(&font_dict_id)
            {
                let font_dict_str: String = font_dict_bytes.iter().map(|&b| b as char).collect();
                parse_font_entries(&font_dict_str, &mut m);
            }
        }
        m
    };

    let mut font_map_by_res_obj: HashMap<usize, HashMap<String, HashMap<u16, String>>> =
        HashMap::new();
    let mut global_fallback_fonts: HashMap<String, HashMap<u16, String>> = HashMap::new();
    for (obj_id, body) in objects {
        let body_str: String = body.iter().map(|&b| b as char).collect();
        let f_map = parse_font_map(&body_str);
        if !f_map.is_empty() {
            for (k, v) in &f_map {
                global_fallback_fonts
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
            font_map_by_res_obj.insert(*obj_id, f_map);
        }
    }

    // 4. Associe chaque objet `/Type /Page` à ses propres `/Resources` et flux `/Contents`
    static RE_IS_PAGE: OnceLock<Regex> = OnceLock::new();
    let re_is_page = RE_IS_PAGE
        .get_or_init(|| Regex::new(r"/Type\s*/Page(?:\b|[^sA-Za-z])").expect("regex is_page"));
    static RE_RES_REF: OnceLock<Regex> = OnceLock::new();
    let re_res_ref = RE_RES_REF
        .get_or_init(|| Regex::new(r"/Resources\s+(\d+)\s+0\s+R").expect("regex res ref"));
    static RE_CONTENTS_SINGLE: OnceLock<Regex> = OnceLock::new();
    let re_contents_single = RE_CONTENTS_SINGLE
        .get_or_init(|| Regex::new(r"/Contents\s+(\d+)\s+0\s+R").expect("regex contents single"));
    static RE_CONTENTS_ARRAY: OnceLock<Regex> = OnceLock::new();
    let re_contents_array = RE_CONTENTS_ARRAY
        .get_or_init(|| Regex::new(r"(?s)/Contents\s*\[(.*?)\]").expect("regex contents array"));
    static RE_OBJ_REF: OnceLock<Regex> = OnceLock::new();
    let re_obj_ref =
        RE_OBJ_REF.get_or_init(|| Regex::new(r"(\d+)\s+0\s+R").expect("regex obj ref"));

    let mut full_text = String::new();
    let mut processed_content_objs: HashSet<usize> = HashSet::new();

    for (obj_id, body) in objects {
        let body_str: String = body.iter().map(|&b| b as char).collect();
        if !re_is_page.is_match(&body_str) {
            continue;
        }

        let page_fonts: &HashMap<String, HashMap<u16, String>> = if let Some(res_id) = re_res_ref
            .captures(&body_str)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<usize>().ok())
            && let Some(fm) = font_map_by_res_obj.get(&res_id)
        {
            fm
        } else if let Some(fm) = font_map_by_res_obj.get(obj_id) {
            fm
        } else {
            &global_fallback_fonts
        };

        let mut content_ids = Vec::new();
        if let Some(cid) = re_contents_single
            .captures(&body_str)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<usize>().ok())
        {
            // Gère aussi un objet indirect contenant un tableau `[N 0 R M 0 R]`
            if let Some(target_body) = obj_by_id.get(&cid)
                && find_subslice(target_body, b"stream").is_none()
            {
                let t_str: String = target_body.iter().map(|&b| b as char).collect();
                if t_str.trim_start().starts_with('[') {
                    for r in re_obj_ref.captures_iter(&t_str) {
                        if let Some(sub_id) =
                            r.get(1).and_then(|m| m.as_str().parse::<usize>().ok())
                        {
                            content_ids.push(sub_id);
                        }
                    }
                } else {
                    content_ids.push(cid);
                }
            } else {
                content_ids.push(cid);
            }
        } else if let Some(arr) = re_contents_array.captures(&body_str).and_then(|c| c.get(1)) {
            for r in re_obj_ref.captures_iter(arr.as_str()) {
                if let Some(cid) = r.get(1).and_then(|m| m.as_str().parse::<usize>().ok()) {
                    content_ids.push(cid);
                }
            }
        }

        for cid in content_ids {
            processed_content_objs.insert(cid);
            if let Some(c_body) = obj_by_id.get(&cid)
                && let Some(stream) = extract_stream_bytes(c_body, obj_by_id)
                && find_subslice(&stream, b"BT").is_some()
                && find_subslice(&stream, b"ET").is_some()
            {
                let chunk =
                    extract_text_from_content_stream(&stream, page_fonts, &global_fallback_fonts);
                if !chunk.trim().is_empty() {
                    if !full_text.is_empty() {
                        full_text.push('\n');
                    }
                    full_text.push_str(chunk.trim());
                }
            }
        }
    }

    // 5. Repli pour tout flux de contenu `BT ... ET` non référencé par un objet `/Page`
    for (obj_id, body) in objects {
        if processed_content_objs.contains(obj_id) {
            continue;
        }
        if let Some(stream) = extract_stream_bytes(body, obj_by_id)
            && find_subslice(&stream, b"BT").is_some()
            && find_subslice(&stream, b"ET").is_some()
        {
            let chunk = extract_text_from_content_stream(
                &stream,
                &global_fallback_fonts,
                &global_fallback_fonts,
            );
            if !chunk.trim().is_empty() {
                if !full_text.is_empty() {
                    full_text.push('\n');
                }
                full_text.push_str(chunk.trim());
            }
        }
    }

    full_text
}

/// Validation structurelle complète d'un PDF compilé par Typst avec groupes de rubriques
/// acceptant les variantes légitimes (casse, accents et espaces normalisés).
pub fn inspect_pdf_file_with_groups(
    path: &Path,
    min_bytes: u64,
    max_pages: usize,
    min_text_chars: usize,
    expected_groups: &[HeadingGroup<'_>],
) -> Result<PdfInspection, String> {
    let meta = fs::metadata(path)
        .map_err(|_| format!("PDF introuvable ou inaccessible : {}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Le chemin n'est pas un fichier : {}",
            path.display()
        ));
    }
    let size_bytes = meta.len();
    if size_bytes < min_bytes {
        return Err(format!(
            "PDF trop petit ({} octets < {} octets minimum).",
            size_bytes, min_bytes
        ));
    }

    let raw =
        fs::read(path).map_err(|_| format!("Impossible de lire le PDF : {}", path.display()))?;
    if !raw.starts_with(b"%PDF-") {
        return Err("Fichier invalide : en-tête magique %PDF- absent.".to_string());
    }
    if find_subslice(&raw, b"%%EOF").is_none() {
        return Err("PDF tronqué ou corrompu : marqueur %%EOF absent.".to_string());
    }

    let raw_latin1: String = raw.iter().map(|&b| b as char).collect();
    let mut page_count = count_pdf_pages(&raw_latin1);
    if page_count == 0 {
        // Repli si `/Pages` ou `/Page` se trouvent dans un flux compressé `/ObjStm`
        let parsed = index_pdf_objects(&raw);
        let mut combined = String::new();
        for (_, body) in &parsed.objects {
            if find_subslice(body, b"stream").is_none() {
                combined.push('\n');
                combined.extend(body.iter().map(|&b| b as char));
            }
        }
        page_count = count_pdf_pages(&combined);
    }
    if page_count == 0 {
        return Err("PDF invalide : aucune page détectée (0 page).".to_string());
    }
    if page_count > max_pages {
        return Err(format!(
            "Débordement de mise en page détecté : {} page(s) > maximum autorisé ({} page(s)).",
            page_count, max_pages
        ));
    }

    let extracted_text = extract_pdf_text(&raw);
    let non_ws_chars = extracted_text
        .chars()
        .filter(|c| !c.is_whitespace())
        .count();
    if non_ws_chars < min_text_chars {
        eprintln!(
            "[cv_validator] Diagnostic extraction ATS insuffisante ({} < {} car.) sur {} : {}",
            non_ws_chars,
            min_text_chars,
            path.display(),
            diagnose_pdf_structure(&raw)
        );
        return Err(format!(
            "Lisibilité ATS insuffisante : seulement {} caractère(s) extractible(s) (< {} minimum).",
            non_ws_chars, min_text_chars
        ));
    }

    let norm_extracted = normalize_cmp(&extracted_text);
    let compact_extracted: String = norm_extracted
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let mut missing = Vec::new();
    for group in expected_groups {
        let matched = group.aliases.iter().any(|alias| {
            let norm_h = normalize_cmp(alias);
            if norm_h.is_empty() {
                return true;
            }
            if norm_extracted.contains(&norm_h) {
                return true;
            }
            // Tolère d'éventuels espaces insérés par le tracking typographique entre lettres
            let compact_h: String = norm_h.chars().filter(|c| !c.is_whitespace()).collect();
            !compact_h.is_empty() && compact_extracted.contains(&compact_h)
        });
        if !matched {
            missing.push(group.label.to_string());
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "Rubrique(s) attendue(s) absente(s) du texte ATS extrait : {}",
            missing.join(", ")
        ));
    }

    Ok(PdfInspection {
        size_bytes,
        page_count,
        extracted_text,
    })
}

/// Validation structurelle complète d'un PDF compilé par Typst :
/// - En-tête magique `%PDF-` et marqueur de fin `%%EOF`
/// - Taille minimale en octets
/// - Nombre de pages réel (`1..=max_pages`, détection de débordement)
/// - Texte extractible lisible ATS (`>= min_text_chars`)
/// - Présence des rubriques attendues (`expected_headings`, comparaison normalisée sans casse/accent)
pub fn inspect_pdf_file(
    path: &Path,
    min_bytes: u64,
    max_pages: usize,
    min_text_chars: usize,
    expected_headings: &[&str],
) -> Result<PdfInspection, String> {
    let groups: Vec<HeadingGroup<'_>> = expected_headings
        .iter()
        .map(|h| HeadingGroup {
            label: h,
            aliases: std::slice::from_ref(h),
        })
        .collect();
    inspect_pdf_file_with_groups(path, min_bytes, max_pages, min_text_chars, &groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf_gen::{ExperienceItem, IdentiteData};
    use std::env;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn load_example_master() -> CvData {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contexte")
            .join("cv_master.example.json");
        let raw = fs::read_to_string(&path).expect("lecture cv_master.example.json");
        serde_json::from_str(&raw).expect("parse cv_master.example.json")
    }

    fn temp_pdf_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge valide")
            .as_nanos();
        env::temp_dir().join(format!("job_agent_pdf_test_{}_{}.pdf", tag, nanos))
    }

    /// Construit un PDF minimaliste mais structurellement valide (N pages, texte ASCII extractible).
    fn build_synthetic_pdf(page_count: usize, text_lines: &[&str]) -> Vec<u8> {
        let mut content = String::from("BT /F1 11 Tf 50 750 Td ");
        for line in text_lines {
            let escaped = line
                .replace('\\', "\\\\")
                .replace('(', "\\(")
                .replace(')', "\\)");
            content.push_str(&format!("({}) Tj 0 -16 Td ", escaped));
        }
        content.push_str("ET");

        let mut kids = String::new();
        let mut page_objs = String::new();
        for p in 0..page_count {
            let obj_id = 4 + p;
            kids.push_str(&format!("{} 0 R ", obj_id));
            page_objs.push_str(&format!(
                "{id} 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /Contents {c} 0 R >>\nendobj\n",
                id = obj_id,
                c = 4 + page_count
            ));
        }
        let content_id = 4 + page_count;

        let pdf = format!(
            "%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [ {kids}] /Count {page_count} >>\nendobj\n\
3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n\
{page_objs}\
{content_id} 0 obj\n<< /Length {len} >>\nstream\n{content}\nendstream\nendobj\n\
%%EOF\n",
            kids = kids,
            page_count = page_count,
            page_objs = page_objs,
            content_id = content_id,
            len = content.len(),
            content = content
        );
        pdf.into_bytes()
    }

    #[test]
    fn rejects_cv_with_unsourced_cert_skill_or_experience() {
        let master = load_example_master();

        // 1. CV strictement conforme à cv_master.example.json -> valide
        let clean_report = validate_cv_against_master(&master, &master);
        assert!(
            clean_report.is_valid(),
            "CV maître doit être valide : {:?}",
            clean_report.violations
        );

        // 2. Ajout d'une certification non sourcée (CISSP / Security+) dans le résumé
        let mut with_cert = master.clone();
        with_cert.resume = "Professionnel visant CISSP et titulaire Security+.".to_string();
        let cert_report = validate_cv_against_master(&with_cert, &master);
        assert!(!cert_report.is_valid());
        assert!(cert_report.summary().contains("CISSP"));
        assert!(cert_report.summary().contains("Security+"));

        // 3. Ajout d'une compétence et d'un employeur absents de cv_master.example.json
        let mut with_fake_exp = master.clone();
        with_fake_exp.competences[0]
            .elements
            .push("Kubernetes Production".to_string());
        with_fake_exp.experiences.push(ExperienceItem {
            poste: "Architecte Sécurité Senior".to_string(),
            entreprise: "Entreprise Inventée Inc.".to_string(),
            dates: "2019 - 2021".to_string(),
            lieu: "Montréal".to_string(),
            puces: vec!["Pilotage SOC global".to_string()],
        });
        let exp_report = validate_cv_against_master(&with_fake_exp, &master);
        assert!(!exp_report.is_valid());
        assert!(exp_report.summary().contains("Kubernetes Production"));
        assert!(exp_report.summary().contains("Entreprise Inventée Inc."));
    }

    #[test]
    fn rejects_letter_with_unsourced_cert_or_fabricated_employer() {
        let master = load_example_master();

        let valid_letter = LettreData {
            langue: "fr".to_string(),
            identite: master.identite.clone(),
            date: "09/12/2026".to_string(),
            destinataire: "Équipe de recrutement".to_string(),
            entreprise: "NordSecure Conseil".to_string(),
            lieu_entreprise: "Longueuil, QC".to_string(),
            objet: "Candidature au poste d'Analyste sécurité junior".to_string(),
            salutation: "Madame, Monsieur,".to_string(),
            paragraphes: vec![
                "Je soumets ma candidature au poste d'Analyste sécurité junior chez NordSecure Conseil.".to_string(),
                "Mon parcours chez Nom de l'entreprise m'a permis d'appliquer Compétence A et Outil C au quotidien.".to_string(),
                "Je reste disponible pour un entretien afin de détailler ma contribution.".to_string(),
            ],
            formule_politesse: "Veuillez agréer mes salutations distinguées.".to_string(),
        };
        let ok_rep = validate_letter_against_master(&valid_letter, &master, "NordSecure Conseil");
        assert!(
            ok_rep.is_valid(),
            "Lettre conforme attendue valide : {:?}",
            ok_rep.violations
        );

        // Lettre reproduisant la dérive observée sur Qwen 8B (extrapolation CISSP/Security+ + employeur fictif)
        let mut drifted = valid_letter.clone();
        drifted.paragraphes[1] =
            "En 2018, j'ai travaillé chez MegaCorp Inventée et je vise actuellement CISSP et Security+."
                .to_string();
        let bad_rep = validate_letter_against_master(&drifted, &master, "NordSecure Conseil");
        assert!(!bad_rep.is_valid());
        let summary = bad_rep.summary();
        assert!(summary.contains("CISSP"));
        assert!(summary.contains("Security+"));
        assert!(summary.contains("2018"));
        assert!(summary.contains("MegaCorp Inventée"));

        // Identité modifiée -> rejetée
        let mut wrong_id = valid_letter;
        wrong_id.identite = IdentiteData {
            nom: "Autre Candidat".to_string(),
            ..master.identite.clone()
        };
        assert!(
            !validate_letter_against_master(&wrong_id, &master, "NordSecure Conseil").is_valid()
        );
    }

    #[test]
    fn pdf_structural_validation_accepts_valid_and_rejects_corrupt_or_overflow() {
        // 1. PDF conforme 1 page avec rubriques attendues
        let valid_path = temp_pdf_path("valid");
        let valid_bytes = build_synthetic_pdf(
            1,
            &[
                "RESUME PROFESSIONNEL",
                "COMPETENCES TECHNIQUES",
                "EXPERIENCE PROFESSIONNELLE",
                "FORMATION",
                "Prenom Nom - Analyse de securite TI et gestion des acces.",
            ],
        );
        fs::write(&valid_path, &valid_bytes).expect("écriture pdf valide");
        let inspected = inspect_pdf_file(
            &valid_path,
            100,
            2,
            40,
            &[
                "RÉSUMÉ PROFESSIONNEL",
                "COMPÉTENCES TECHNIQUES",
                "EXPÉRIENCE PROFESSIONNELLE",
                "FORMATION",
            ],
        )
        .expect("PDF valide doit passer l'inspection");
        assert_eq!(inspected.page_count, 1);
        let _ = fs::remove_file(&valid_path);

        // 2. PDF en débordement (3 pages pour un CV plafonné à 2 pages)
        let overflow_path = temp_pdf_path("overflow");
        let overflow_bytes = build_synthetic_pdf(
            3,
            &[
                "RESUME PROFESSIONNEL",
                "COMPETENCES TECHNIQUES",
                "EXPERIENCE PROFESSIONNELLE",
                "FORMATION",
            ],
        );
        fs::write(&overflow_path, &overflow_bytes).expect("écriture pdf débordement");
        let overflow_err =
            inspect_pdf_file(&overflow_path, 100, 2, 20, &["FORMATION"]).unwrap_err();
        assert!(overflow_err.contains("Débordement"));
        let _ = fs::remove_file(&overflow_path);

        // 3. PDF vide / sans texte extractible ATS
        let blank_path = temp_pdf_path("blank");
        let blank_bytes = build_synthetic_pdf(1, &[""]);
        fs::write(&blank_path, &blank_bytes).expect("écriture pdf vide");
        let blank_err = inspect_pdf_file(&blank_path, 100, 2, 20, &[]).unwrap_err();
        assert!(blank_err.contains("Lisibilité ATS"));
        let _ = fs::remove_file(&blank_path);

        // 4. Fichier corrompu (sans %%EOF)
        let corrupt_path = temp_pdf_path("corrupt");
        fs::write(&corrupt_path, b"%PDF-1.7\n1 0 obj\n<< >>\nendobj\n").expect("écriture corrompu");
        let corrupt_err = inspect_pdf_file(&corrupt_path, 10, 2, 1, &[]).unwrap_err();
        assert!(corrupt_err.contains("%%EOF"));
        let _ = fs::remove_file(&corrupt_path);
    }

    #[test]
    fn typst_compiled_example_cv_passes_ats_structural_inspection() {
        let typst_ok = Command::new("typst")
            .arg("--version")
            .creation_flags(0x08000000)
            .output()
            .is_ok_and(|o| o.status.success());
        if !typst_ok {
            return;
        }

        let job_agent_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let out_pdf = temp_pdf_path("typst_real");
        let status = Command::new("typst")
            .args([
                "compile",
                "--root",
                &job_agent_dir.to_string_lossy(),
                "--input",
                "data=/contexte/cv_master.example.json",
                &job_agent_dir.join("templates/cv.typ").to_string_lossy(),
                &out_pdf.to_string_lossy(),
            ])
            .creation_flags(0x08000000)
            .status()
            .expect("lancement typst");
        assert!(status.success(), "typst compile doit réussir sur le modèle");

        let inspection = inspect_pdf_file(
            &out_pdf,
            25_000,
            2,
            100,
            &[
                "RÉSUMÉ PROFESSIONNEL",
                "COMPÉTENCES TECHNIQUES",
                "EXPÉRIENCE PROFESSIONNELLE",
                "FORMATION",
            ],
        )
        .expect("CV Typst compilé doit passer l'inspection ATS complète");
        assert_eq!(inspection.page_count, 1);
        assert!(inspection.size_bytes >= 25_000);
        assert!(inspection.extracted_text.contains("FORMATION"));

        let _ = fs::remove_file(&out_pdf);
    }

    #[test]
    fn typst_compiled_two_page_french_cv_decodes_all_accented_headings() {
        let typst_ok = Command::new("typst")
            .arg("--version")
            .creation_flags(0x08000000)
            .output()
            .is_ok_and(|o| o.status.success());
        if !typst_ok {
            return;
        }

        // Reproduit exactement un CV français de 2 pages où Typst crée un dictionnaire
        // `/Resources` par page (renumérotant `/f0`, `/f3` entre la page 1 et la page 2)
        let mut master = load_example_master();
        master.langue = "fr".to_string();
        let exp_template = master.experiences[0].clone();
        master.experiences = (0..14)
            .map(|idx| ExperienceItem {
                poste: format!("{} #{}", exp_template.poste, idx + 1),
                ..exp_template.clone()
            })
            .collect();
        let form_template = master.formations[0].clone();
        master.formations = vec![form_template.clone(), form_template.clone(), form_template];
        let proj_template = master.projets[0].clone();
        master.projets = vec![
            proj_template.clone(),
            proj_template.clone(),
            proj_template.clone(),
            proj_template,
        ];

        let job_agent_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let output_dir = job_agent_dir.join("output");
        fs::create_dir_all(&output_dir).expect("création output");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge valide")
            .as_nanos();
        let temp_json_name = format!("_test_two_page_{}.json", nanos);
        let temp_json_path = output_dir.join(&temp_json_name);
        let out_pdf = temp_pdf_path("typst_two_page_fr");

        let serialized = serde_json::to_string_pretty(&master).expect("sérialisation");
        fs::write(&temp_json_path, serialized).expect("écriture json 2 pages");

        let status = Command::new("typst")
            .args([
                "compile",
                "--root",
                &job_agent_dir.to_string_lossy(),
                "--input",
                &format!("data=/output/{}", temp_json_name),
                &job_agent_dir.join("templates/cv.typ").to_string_lossy(),
                &out_pdf.to_string_lossy(),
            ])
            .creation_flags(0x08000000)
            .status()
            .expect("lancement typst");
        let _ = fs::remove_file(&temp_json_path);
        assert!(status.success(), "typst compile 2 pages doit réussir");

        let groups = expected_cv_heading_groups("fr");
        let inspection = inspect_pdf_file_with_groups(&out_pdf, 25_000, 2, 120, &groups)
            .expect("CV Typst 2 pages avec rubriques accentuées doit être validé intégralement");
        assert_eq!(inspection.page_count, 2);

        let norm = normalize_cmp(&inspection.extracted_text);
        assert!(norm.contains("resume professionnel"));
        assert!(norm.contains("competences techniques"));
        assert!(norm.contains("experience professionnelle"));
        assert!(norm.contains("formation"));

        let _ = fs::remove_file(&out_pdf);
    }

    #[test]
    fn tounicode_bfrange_array_and_decomposed_accents_decode_cleanly() {
        let cmap = "\
begincmap
1 beginbfrange
<0001> <0004> [<0052> <00450301> <0053> <0055>]
endbfrange
1 beginbfchar
<0005> <004D>
<0006> <00C9>
endbfchar
endcmap";
        let map = parse_tounicode_cmap(cmap);
        let raw = [
            0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06,
        ];
        let decoded = decode_glyph_bytes(&raw, Some(&map));
        assert_eq!(normalize_cmp(&decoded), "resume");
    }

    #[test]
    fn tounicode_bfrange_scalar_increments_multi_unit_utf16be() {
        let cmap = "\
begincmap
1 beginbfrange
<0010> <0012> <00450300>
endbfrange
endcmap";
        let map = parse_tounicode_cmap(cmap);
        let raw = [0x00, 0x10, 0x00, 0x11, 0x00, 0x12];
        let decoded = decode_glyph_bytes(&raw, Some(&map));
        // U+0045 + U+0300 (È), U+0045 + U+0301 (É), U+0045 + U+0302 (Ê)
        assert_eq!(normalize_cmp(&decoded), "eee");
    }

    #[test]
    fn indirect_font_dict_and_non_font_operators_preserve_accented_headings() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let headings = [
            "RÉSUMÉ PROFESSIONNEL",
            "COMPÉTENCES TECHNIQUES",
            "EXPÉRIENCE PROFESSIONNELLE",
            "FORMATION",
        ];

        // Construit une table ToUnicode UTF-16BE et des glyphes CID 2 octets pour les 4 rubriques
        let mut char_to_cid: HashMap<char, u16> = HashMap::new();
        let mut next_cid: u16 = 1;
        let mut bfchar_lines = String::new();
        let mut encoded_lines = Vec::new();

        for h in headings {
            let mut hex_seq = String::new();
            for ch in h.chars() {
                let cid = *char_to_cid.entry(ch).or_insert_with(|| {
                    let assigned = next_cid;
                    next_cid += 1;
                    let mut utf16 = [0u16; 2];
                    let units = ch.encode_utf16(&mut utf16);
                    let dst_hex: String = units.iter().map(|u| format!("{:04X}", u)).collect();
                    bfchar_lines.push_str(&format!("<{:04X}> <{}>\n", assigned, dst_hex));
                    assigned
                });
                hex_seq.push_str(&format!("{:04X}", cid));
            }
            encoded_lines.push(hex_seq);
        }

        let cmap_plain = format!(
            "begincmap\n{} beginbfchar\n{}endbfchar\nendcmap\n",
            char_to_cid.len(),
            bfchar_lines
        );
        let mut cmap_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        cmap_enc
            .write_all(cmap_plain.as_bytes())
            .expect("zlib cmap");
        let cmap_zlib = cmap_enc.finish().expect("finish cmap");

        // Flux de contenu incluant /GS0 gs et /Span << /MCID 0 >> BDC proches d'un /f0 10 Tf
        let content_plain = format!(
            "BT /f0 10 Tf /GS0 gs <{}> Tj /Span << /MCID 0 >> BDC <{}> Tj EMC /f0 10 Tf <{}> Tj <{}> Tj ET",
            encoded_lines[0], encoded_lines[1], encoded_lines[2], encoded_lines[3]
        );
        let mut content_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        content_enc
            .write_all(content_plain.as_bytes())
            .expect("zlib content");
        let content_zlib = content_enc.finish().expect("finish content");

        // Assemble un PDF avec dictionnaire `/Font 7 0 R` indirect dans `/Resources 6 0 R`
        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.7\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources 6 0 R /Contents 8 0 R >>\nendobj\n\
4 0 obj\n<< /Type /Font /Subtype /Type0 /ToUnicode 5 0 R >>\nendobj\n",
        );
        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
                cmap_zlib.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&cmap_zlib);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\n\
6 0 obj\n<< /Font 7 0 R >>\nendobj\n\
7 0 obj\n<< /f0 4 0 R >>\nendobj\n",
        );
        pdf.extend_from_slice(
            format!(
                "8 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
                content_zlib.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&content_zlib);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let pdf_path = temp_pdf_path("indirect_font_accented");
        fs::write(&pdf_path, &pdf).expect("écriture pdf indirect");
        let groups = expected_cv_heading_groups("fr");
        let insp = inspect_pdf_file_with_groups(&pdf_path, 100, 2, 40, &groups)
            .expect("les 4 rubriques accentuées via /Font indirect doivent être reconnues");
        assert_eq!(insp.page_count, 1);
        let norm = normalize_cmp(&insp.extracted_text);
        assert!(norm.contains("resume professionnel"));
        assert!(norm.contains("competences techniques"));
        assert!(norm.contains("experience professionnelle"));
        assert!(norm.contains("formation"));
        let _ = fs::remove_file(&pdf_path);
    }

    #[test]
    fn temporal_consistency_detects_ended_experience_written_in_present_tense() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 14).expect("date valide");
        assert!(is_experience_ended("Mai 2026 – Août 2026", today));
        assert!(is_experience_ended("2024 - 2025", today));
        assert!(!is_experience_ended("Septembre 2026 – Présent", today));
        assert!(!is_experience_ended("Janvier 2026 – En cours", today));

        let mut master = load_example_master();
        master.experiences[0].dates = "Mai 2026 – Août 2026".to_string();
        let timeline = build_temporal_timeline_prompt(&master, today);
        assert!(timeline.contains("2026-12-14"));
        assert!(timeline.contains("TERMINÉE — PASSÉ OBLIGATOIRE"));

        let letter_present = LettreData {
            langue: "fr".to_string(),
            identite: master.identite.clone(),
            date: "14/12/2026".to_string(),
            destinataire: "Équipe de recrutement".to_string(),
            entreprise: "NordSecure Conseil".to_string(),
            lieu_entreprise: "Longueuil, QC".to_string(),
            objet: "Candidature au poste d'Analyste SOC".to_string(),
            salutation: "Madame, Monsieur,".to_string(),
            paragraphes: vec![
                "Je travaille chez Nom de l'entreprise sur l'administration TI.".to_string(),
            ],
            formule_politesse: "Salutations distinguées.".to_string(),
        };
        let rep = validate_letter_against_master_on_date(
            &letter_present,
            &master,
            "NordSecure Conseil",
            today,
        );
        assert!(!rep.is_valid());
        assert!(rep.summary().contains("Incohérence temporelle"));

        let mut letter_past = letter_present;
        letter_past.paragraphes = vec![
            "Lors de mon passage chez Nom de l'entreprise, j'ai assuré le soutien TI.".to_string(),
        ];
        let rep_ok = validate_letter_against_master_on_date(
            &letter_past,
            &master,
            "NordSecure Conseil",
            today,
        );
        assert!(
            rep_ok.is_valid(),
            "lettre au passé attendue valide : {:?}",
            rep_ok.violations
        );
    }

    #[test]
    fn ai_slop_detector_flags_banned_cliches() {
        let bad = "J'espère que ce courriel vous trouve bien. Je suis passionné par la cybersécurité et force de proposition.";
        let hits = find_ai_slop_cliches(bad);
        assert!(hits.len() >= 3);
        assert!(
            find_ai_slop_cliches("J'ai analysé les journaux SIEM et durci Active Directory.")
                .is_empty()
        );
    }

    #[test]
    fn letter_75_flate_trailing_eol_objstm_contents_array_and_typst_extract_cleanly() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        // 1. Trouve une charge utile BT..ET dont le flux zlib compressé se termine réellement
        //    par 0x0A ('\n') — cas exact qui provoquait `0 caractère(s) extractible(s)` quand
        //    un `while ends_with(\n|\r)` tronquait la somme Adler-32.
        let mut chosen_zlib: Option<Vec<u8>> = None;
        for pad in 0..300usize {
            let suffix = "a".repeat(pad);
            let content = format!(
                "BT /F1 11 Tf [(Objet : Administrateur Reseaux - Fed IT) -12 ( )] TJ \
                 <50 72 65 6E 6F 6D 20 4E 6F 6D> Tj (Gestion Windows 10/11 et Active Directory.) ' \
                 0 0 (Disponible pour entretien. {}) \" ET",
                suffix
            );
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(content.as_bytes()).expect("zlib content");
            let z = enc.finish().expect("finish zlib");
            if z.ends_with(b"\n") {
                chosen_zlib = Some(z);
                break;
            }
        }
        let z_part1 = chosen_zlib.expect("flux zlib terminant par 0x0A trouvé");

        let part2_plain =
            b"BT /F1 11 Tf (Suite du flux multi-contents sur reseaux LAN/WAN et securite.) Tj ET";
        let mut enc2 = ZlibEncoder::new(Vec::new(), Compression::default());
        enc2.write_all(part2_plain).expect("zlib part2");
        let z_part2 = enc2.finish().expect("finish part2");

        // Place `/Page` (obj 3) avec `/Contents [5 0 R 6 0 R]` dans un `/ObjStm` compressé (obj 4)
        let page_body = b"<< /Type /Page /Parent 2 0 R /Contents [5 0 R 6 0 R] >>";
        let objstm_index = b"3 0 ";
        let mut objstm_plain = Vec::new();
        objstm_plain.extend_from_slice(objstm_index);
        objstm_plain.extend_from_slice(page_body);
        let mut enc_stm = ZlibEncoder::new(Vec::new(), Compression::default());
        enc_stm.write_all(&objstm_plain).expect("zlib objstm");
        let z_objstm = enc_stm.finish().expect("finish objstm");

        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.5\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>\nendobj\n",
        );
        pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /ObjStm /N 1 /First {} /Filter /FlateDecode /Length {} >>\nstream\n",
                objstm_index.len(),
                z_objstm.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&z_objstm);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
                z_part1.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&z_part1);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(
            format!(
                "6 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
                z_part2.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&z_part2);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let syn_path = temp_pdf_path("letter75_synthetic");
        fs::write(&syn_path, &pdf).expect("écriture pdf lettre 75");
        let insp = inspect_pdf_file(&syn_path, 100, 1, 80, &["Objet", "Prenom Nom"]).expect(
            "le flux zlib terminant par 0x0A + ObjStm + Contents array doit extraire tout le texte",
        );
        assert_eq!(insp.page_count, 1);
        assert!(insp.extracted_text.contains("Fed IT"));
        assert!(insp.extracted_text.contains("LAN/WAN"));
        let _ = fs::remove_file(&syn_path);

        // 2. Compile réellement `templates/lettre.typ` pour l'offre #75 (Administrateur Réseaux — Fed IT)
        let typst_ok = Command::new("typst")
            .arg("--version")
            .creation_flags(0x08000000)
            .output()
            .is_ok_and(|o| o.status.success());
        if !typst_ok {
            return;
        }

        let master = load_example_master();
        let letter = LettreData {
            langue: "fr".to_string(),
            identite: master.identite.clone(),
            date: "14/12/2026".to_string(),
            destinataire: "Équipe de recrutement".to_string(),
            entreprise: "Fed IT".to_string(),
            lieu_entreprise: "Montréal, QC".to_string(),
            objet: "Candidature au poste d'Administrateur Réseaux".to_string(),
            salutation: "Madame, Monsieur,".to_string(),
            paragraphes: vec![
                "Je soumets ma candidature pour le poste d'Administrateur Réseaux chez Fed IT.".to_string(),
                "Lors de mes expériences en environnement TI, j'ai administré Windows 10/11, Active Directory et les réseaux d'entreprise tout en assurant le triage d'incidents.".to_string(),
                "Je reste disponible pour échanger en entrevue sur ma contribution au sein de votre équipe.".to_string(),
            ],
            formule_politesse: "Cordialement,".to_string(),
        };

        let job_agent_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let output_dir = job_agent_dir.join("output");
        fs::create_dir_all(&output_dir).expect("création output");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge valide")
            .as_nanos();
        let temp_json_name = format!("_test_letter_75_{}.json", nanos);
        let temp_json_path = output_dir.join(&temp_json_name);
        let out_pdf = temp_pdf_path("typst_letter_75");

        fs::write(
            &temp_json_path,
            serde_json::to_string_pretty(&letter).expect("sérialisation lettre 75"),
        )
        .expect("écriture json lettre 75");

        let status = Command::new("typst")
            .args([
                "compile",
                "--root",
                &job_agent_dir.to_string_lossy(),
                "--input",
                &format!("data=/output/{}", temp_json_name),
                &job_agent_dir.join("templates/lettre.typ").to_string_lossy(),
                &out_pdf.to_string_lossy(),
            ])
            .creation_flags(0x08000000)
            .status()
            .expect("lancement typst lettre 75");
        let _ = fs::remove_file(&temp_json_path);
        assert!(status.success(), "typst compile lettre #75 doit réussir");

        let insp_real = inspect_pdf_file(&out_pdf, 12_000, 1, 80, &["Objet", &master.identite.nom])
            .expect("la lettre Typst #75 doit passer l'inspection ATS complète");
        assert_eq!(insp_real.page_count, 1);
        assert!(insp_real.extracted_text.contains("Fed IT"));
        let _ = fs::remove_file(&out_pdf);
    }
}
