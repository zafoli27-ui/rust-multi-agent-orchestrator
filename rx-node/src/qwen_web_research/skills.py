"""Skill registry and deterministic FR/EN anti-AI-slop, cadence, concision, and ATS keyword auditor."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"

# Curated bilingual AI-slop clichés, filler openers, and hype buzzwords.
FR_SLOP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ouverture cliché IA", re.compile(r"(?i)j['’]esp[èe]re que ce (?:courriel|message|mail) vous trouve bien")),
    ("cliché 'passionné par'", re.compile(r"(?i)\bpassionn[ée]e?s?\s+par\b")),
    ("cliché 'dynamique et motivé'", re.compile(r"(?i)\bdynamique\s+et\s+motiv[ée]")),
    ("cliché 'force de proposition'", re.compile(r"(?i)\bforce\s+de\s+proposition\b")),
    ("remplissage 'monde en constante évolution'", re.compile(r"(?i)monde\s+en\s+constante\s+[ée]volution")),
    ("cliché 'paysage numérique/cyber'", re.compile(r"(?i)\bpaysage\s+(?:num[ée]rique|cyber|technologique)\b")),
    ("cliché 'à la pointe de'", re.compile(r"(?i)[àa]\s+la\s+pointe\s+de\b")),
    ("cliché 'véritable levier'", re.compile(r"(?i)v[ée]ritable\s+levier\b")),
    ("cliché 'fort d'une solide expérience'", re.compile(r"(?i)\bfort(?:e)?\s+d['’]une\s+solide\s+exp[ée]rience\b")),
    ("cliché 'atout majeur'", re.compile(r"(?i)\batout\s+majeur\b")),
    ("cliché 'enjeux cruciaux'", re.compile(r"(?i)\benjeux\s+(?:cruciaux|majeurs|strat[ée]giques)\b")),
    ("cliché 'au cœur de'", re.compile(r"(?i)\bau\s+c(?:œ|oe)ur\s+de\b")),
    ("clôture lourde 'n'hésitez surtout pas'", re.compile(r"(?i)n['’]h[ée]sitez\s+surtout\s+pas\b")),
    ("formule lourde 'me permet de vous soumettre'", re.compile(r"(?i)me\s+permets?\s+de\s+vous\s+soumettre\b")),
    ("flatterie artificielle 'entreprise leader/innovante'", re.compile(r"(?i)entreprise\s+(?:leader|innovante|visionnaire)\b")),
    ("buzzword 'synergie'", re.compile(r"(?i)\bsynergie(?:s)?\b")),
    ("buzzword 'solution robuste'", re.compile(r"(?i)\bsolutions?\s+robustes?\b")),
    ("superlatif invérifiable 'maîtrise parfaite'", re.compile(r"(?i)\bma[îi]trise\s+parfaite\b")),
]

EN_SLOP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("cliché opener 'hope this email finds you well'", re.compile(r"(?i)hope\s+this\s+(?:email|message|note)\s+finds\s+you\s+well")),
    ("cliché 'express my keen interest'", re.compile(r"(?i)writing\s+to\s+express\s+my\s+(?:keen|strong|sincere)?\s*interest")),
    ("buzzword 'delve'", re.compile(r"(?i)\bdelve(?:s|d|ing)?\b")),
    ("buzzword 'tapestry'", re.compile(r"(?i)\btapestry\b")),
    ("cliché 'testament to'", re.compile(r"(?i)\btestament\s+to\b")),
    ("cliché 'passionate about'", re.compile(r"(?i)\bpassionate\s+about\b")),
    ("buzzword 'cutting-edge'", re.compile(r"(?i)\bcutting[- ]edge\b")),
    ("cliché 'results-driven'", re.compile(r"(?i)\bresults[- ]driven\b")),
    ("cliché 'proven track record'", re.compile(r"(?i)\bproven\s+track\s+record\b")),
    ("buzzword 'synergy'", re.compile(r"(?i)\bsynerg(?:y|ies|ize)\b")),
    ("buzzword 'game-changer'", re.compile(r"(?i)\bgame[- ]chang(?:er|ing)\b")),
    ("cliché 'thrilled to'", re.compile(r"(?i)\bthrilled\s+to\b")),
    ("buzzword 'leverage my dynamic'", re.compile(r"(?i)\bleverage\s+my\b")),
    ("buzzword 'seamless'", re.compile(r"(?i)\bseamless(?:ly)?\b")),
    ("buzzword 'robust'", re.compile(r"(?i)\brobust\b")),
    ("cliché 'fast-paced / ever-evolving landscape'", re.compile(r"(?i)(?:ever[- ]evolving|rapidly\s+evolving)\s+(?:landscape|world|threat)")),
    ("buzzword 'spearheaded'", re.compile(r"(?i)\bspearheaded\b")),
    ("cliché 'thought leader'", re.compile(r"(?i)\bthought\s+leader\b")),
]

VAGUE_CV_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("formulation passive 'responsable de'", re.compile(r"(?i)\bresponsable\s+de\b")),
    ("formulation vague 'participation à'", re.compile(r"(?i)\bparticipation\s+[àa]\b")),
    ("formulation vague 'diverses tâches'", re.compile(r"(?i)\bdiverses?\s+t[âa]ches?\b")),
    ("formulation passive 'responsible for'", re.compile(r"(?i)\bresponsible\s+for\b")),
    ("formulation vague 'assisted with'", re.compile(r"(?i)\bassisted\s+with\b")),
    ("formulation vague 'various tasks'", re.compile(r"(?i)\bvarious\s+tasks\b")),
    ("exagération sans preuve 'expert en tout / world-class'", re.compile(r"(?i)\b(?:world[- ]class|best[- ]in[- ]class|ma[îi]trise\s+totale)\b")),
]

ATTACHMENT_CONTRADICTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pièce jointe contredite (FR: envoyer/transmettre mon CV)", re.compile(r"(?i)\b(?:je\s+(?:peux|pourrai[s]?|serais\s+ravi\s+de)\s+vous\s+(?:envoyer|transmettre|partager)\s+mon\s+cv|mon\s+cv\s+(?:est\s+disponible\s+)?sur\s+demande)\b")),
    ("attachment contradiction (EN: send/share my resume/CV)", re.compile(r"(?i)\b(?:(?:i\s+can|happy\s+to)\s+(?:send|share)\s+(?:you\s+)?my\s+(?:r[ée]sum[ée]|cv)|send\s+(?:over\s+)?my\s+(?:r[ée]sum[ée]|cv)\s+upon\s+request)\b")),
]

PHONE_NUMBER_RE = re.compile(
    r"(?<!\d)(?:\+?1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)"
)

WORD_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9_+#.-]+")
SENTENCE_SPLIT_RE = re.compile(r"[.!?]+(?:\s+|$)")


@dataclass(frozen=True)
class SkillSpec:
    name: str
    path: Path
    instructions: str
    rubric: dict[str, Any]
    summary: str


def _parse_skill_summary(markdown: str, name: str) -> str:
    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped.removeprefix("# ").strip()
    return name


def discover_skills(skills_dir: Path | None = None) -> dict[str, SkillSpec]:
    root = skills_dir or SKILLS_DIR
    found: dict[str, SkillSpec] = {}
    if not root.exists():
        return found
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        skill_md = child / "SKILL.md"
        if not skill_md.exists():
            continue
        text = skill_md.read_text(encoding="utf-8").strip()
        rubric_path = child / "rubric.json"
        rubric: dict[str, Any] = {}
        if rubric_path.exists():
            try:
                rubric = json.loads(rubric_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                rubric = {}
        found[child.name] = SkillSpec(
            name=child.name,
            path=skill_md,
            instructions=text,
            rubric=rubric,
            summary=_parse_skill_summary(text, child.name),
        )
    return found


def list_skills_text(skills_dir: Path | None = None) -> str:
    skills = discover_skills(skills_dir)
    if not skills:
        return "No specialized skills found."
    lines = ["Available specialized skills:", ""]
    for spec in skills.values():
        langs = ", ".join(spec.rubric.get("languages", ["fr", "en"]))
        mode = spec.rubric.get("mode", "general")
        lines.append(f"- `{spec.name}` (mode={mode}, languages={langs}): {spec.summary}")
    return "\n".join(lines)


def get_skill_instructions_text(skill_name: str, skills_dir: Path | None = None) -> str:
    key = (skill_name or "").strip().lower()
    skills = discover_skills(skills_dir)
    if key not in skills:
        avail = ", ".join(sorted(skills.keys())) or "none"
        return f"Unknown skill '{skill_name}'. Available skills: {avail}."
    spec = skills[key]
    rubric_block = json.dumps(spec.rubric, indent=2, ensure_ascii=False) if spec.rubric else "{}"
    return f"{spec.instructions}\n\n## Evaluation Rubric (JSON)\n```json\n{rubric_block}\n```"


def _detect_language(text: str) -> str:
    tl = text.lower()
    fr_hits = sum(
        1 for w in ("bonjour", "madame", "monsieur", "cordialement", "équipe", "expérience", "compétences", "sécurité", "poste", "candidature", "avec", "pour", "dans")
        if re.search(rf"\b{re.escape(w)}\b", tl)
    )
    en_hits = sum(
        1 for w in ("hello", "dear", "regards", "team", "experience", "skills", "security", "role", "application", "with", "for", "your")
        if re.search(rf"\b{re.escape(w)}\b", tl)
    )
    return "fr" if fr_hits >= en_hits else "en"


def analyze_text_quality(
    text: str,
    *,
    language: str = "auto",
    mode: str = "email",
    target_keywords: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministic anti-AI-slop, cadence, concision, and optional ATS keyword audit."""
    clean = (text or "").strip()
    if not clean:
        return {"error": "Empty text provided."}

    lang = _detect_language(clean) if (language or "auto").lower() == "auto" else language.lower()
    norm_mode = "cv" if (mode or "").lower() == "cv" else "email"

    words = WORD_RE.findall(clean)
    word_count = len(words)

    # Check both FR & EN slop patterns (prioritizing detected language, plus cross-language leaks)
    slop_hits: list[dict[str, str]] = []
    for label, pat in FR_SLOP_PATTERNS + EN_SLOP_PATTERNS:
        for m in pat.finditer(clean):
            slop_hits.append({"rule": label, "match": m.group(0)})

    vague_hits: list[dict[str, str]] = []
    if norm_mode == "cv":
        for label, pat in VAGUE_CV_PATTERNS:
            for m in pat.finditer(clean):
                vague_hits.append({"rule": label, "match": m.group(0)})

    policy_violations: list[dict[str, str]] = []
    if norm_mode == "email":
        for label, pat in ATTACHMENT_CONTRADICTION_PATTERNS:
            for m in pat.finditer(clean):
                policy_violations.append({"rule": label, "match": m.group(0)})
        for m in PHONE_NUMBER_RE.finditer(clean):
            policy_violations.append({"rule": "numéro de téléphone interdit dans le courriel/signature", "match": m.group(0)})

    em_dash_count = clean.count("—")
    exclamation_count = clean.count("!")

    # Sentence length distribution (detect monotone AI rhythm)
    sentences = [s.strip() for s in SENTENCE_SPLIT_RE.split(clean) if len(WORD_RE.findall(s)) >= 3]
    sent_lengths = [len(WORD_RE.findall(s)) for s in sentences]
    avg_sent_len = round(sum(sent_lengths) / len(sent_lengths), 1) if sent_lengths else 0.0
    if len(sent_lengths) >= 4:
        mean = sum(sent_lengths) / len(sent_lengths)
        std_sent_len = round(math.sqrt(sum((x - mean) ** 2 for x in sent_lengths) / len(sent_lengths)), 1)
    else:
        std_sent_len = None

    # Bullet repetition check (e.g., 4+ bullets starting with the exact same word or very similar length)
    bullet_lines = [ln.strip() for ln in clean.splitlines() if re.match(r"^\s*[-*•]\s+", ln)]
    bullet_starts: dict[str, int] = {}
    for b in bullet_lines:
        stripped = re.sub(r"^\s*[-*•]\s+", "", b)
        first_word = (WORD_RE.findall(stripped) or [""])[0].lower()
        if first_word:
            bullet_starts[first_word] = bullet_starts.get(first_word, 0) + 1
    repeated_starters = {k: v for k, v in bullet_starts.items() if v >= 3}

    warnings: list[str] = []
    penalties = 0.0

    if slop_hits:
        penalties += min(5.5, len(slop_hits) * 1.4)
        warnings.append(f"Detected {len(slop_hits)} AI-slop / cliché expression(s) to rewrite.")
    if vague_hits:
        penalties += min(2.5, len(vague_hits) * 0.7)
        warnings.append(f"Detected {len(vague_hits)} vague/passive CV phrase(s) lacking concrete impact.")
    if policy_violations:
        penalties += min(5.0, len(policy_violations) * 2.5)
        warnings.append(
            f"Detected {len(policy_violations)} outreach policy violation(s) (CV already attached / zero phone number)."
        )

    if norm_mode == "email":
        if word_count > 175:
            penalties += 2.0
            warnings.append(f"Email is too long ({word_count} words; target 85–160 words, hard max 175).")
        elif word_count > 160:
            penalties += 0.8
            warnings.append(f"Email is slightly verbose ({word_count} words; ideal target 80–160 words).")
        elif word_count < 45:
            penalties += 0.8
            warnings.append(f"Email is very brief ({word_count} words); verify it carries concrete proof.")
        if em_dash_count > 1:
            penalties += 0.6
            warnings.append(f"Frequent em-dashes ({em_dash_count}); keep at most 1 for a natural tone.")
        if exclamation_count > 0:
            penalties += 0.5 * min(exclamation_count, 3)
            warnings.append(f"Exclamation mark(s) found ({exclamation_count}); avoid in sober outreach emails.")
    else:
        if word_count > 900:
            penalties += 1.5
            warnings.append(f"CV excerpt is long ({word_count} words; risk of losing recruiter focus on 1-page resume).")
        if repeated_starters:
            penalties += 0.6
            warnings.append(f"Repetitive bullet openings detected: {repeated_starters}.")

    if std_sent_len is not None and std_sent_len < 3.0 and len(sent_lengths) >= 5:
        penalties += 0.6
        warnings.append(f"Uniform sentence cadence (stddev={std_sent_len} words); vary sentence length.")

    # Optional ATS keyword coverage & stuffing check
    ats_report: dict[str, Any] | None = None
    if target_keywords:
        lower_text = clean.lower()
        present: list[str] = []
        missing: list[str] = []
        stuffed: list[str] = []
        for kw in target_keywords:
            k = kw.strip()
            if not k:
                continue
            matches = len(re.findall(rf"(?<!\w){re.escape(k.lower())}(?!\w)", lower_text))
            if matches > 0:
                present.append(k)
                if matches >= 6:
                    stuffed.append(f"{k} ({matches}x)")
            else:
                missing.append(k)
        coverage_pct = round(100.0 * len(present) / max(1, len(present) + len(missing)), 1)
        if stuffed:
            penalties += 1.0
            warnings.append(f"Possible keyword stuffing detected: {', '.join(stuffed)}.")
        ats_report = {
            "coverage_pct": coverage_pct,
            "present": present,
            "missing_to_verify_with_candidate": missing,
            "stuffing_warnings": stuffed,
        }

    naturalness_score = round(max(1.0, min(10.0, 10.0 - penalties)), 1)
    verdict = (
        "PASS"
        if naturalness_score >= 8.0 and not slop_hits and not policy_violations
        else ("NEEDS_POLISH" if naturalness_score >= 6.0 else "HIGH_SLOP_RISK")
    )

    return {
        "verdict": verdict,
        "naturalness_score_10": naturalness_score,
        "mode": norm_mode,
        "detected_language": lang,
        "word_count": word_count,
        "sentence_count": len(sent_lengths),
        "avg_sentence_words": avg_sent_len,
        "sentence_length_stddev": std_sent_len,
        "em_dash_count": em_dash_count,
        "exclamation_count": exclamation_count,
        "slop_hits": slop_hits,
        "vague_cv_hits": vague_hits,
        "policy_violations": policy_violations,
        "repeated_bullet_starters": repeated_starters,
        "ats_keywords": ats_report,
        "warnings": warnings,
    }


def format_audit_report(result: dict[str, Any]) -> str:
    if "error" in result:
        return f"Audit error: {result['error']}"
    lines = [
        f"ANTI-AI-SLOP AUDIT: {result['verdict']} | Score: {result['naturalness_score_10']}/10",
        f"Mode: {result['mode']} | Language: {result['detected_language']} | Words: {result['word_count']} | "
        f"Sentences: {result['sentence_count']} (avg={result['avg_sentence_words']}w, stddev={result['sentence_length_stddev']})",
        f"Style markers: em_dashes={result['em_dash_count']}, exclamations={result['exclamation_count']}",
    ]
    if result["slop_hits"]:
        lines.append("Flagged AI-slop clichés:")
        for hit in result["slop_hits"]:
            lines.append(f"  - [{hit['rule']}] -> {hit['match']!r}")
    else:
        lines.append("Flagged AI-slop clichés: none")

    if result["vague_cv_hits"]:
        lines.append("Flagged vague CV formulations:")
        for hit in result["vague_cv_hits"]:
            lines.append(f"  - [{hit['rule']}] -> {hit['match']!r}")

    if result.get("policy_violations"):
        lines.append("Flagged outreach policy violations:")
        for hit in result["policy_violations"]:
            lines.append(f"  - [{hit['rule']}] -> {hit['match']!r}")

    if result["ats_keywords"]:
        ats = result["ats_keywords"]
        lines.append(
            f"ATS Keyword Coverage: {ats['coverage_pct']}% | Present: {', '.join(ats['present']) or 'none'}"
        )
        if ats["missing_to_verify_with_candidate"]:
            lines.append(
                "Missing keywords (DO NOT invent; confirm with candidate): "
                + ", ".join(ats["missing_to_verify_with_candidate"])
            )
        if ats["stuffing_warnings"]:
            lines.append("Keyword stuffing alerts: " + ", ".join(ats["stuffing_warnings"]))

    if result["warnings"]:
        lines.append("Warnings:")
        for w in result["warnings"]:
            lines.append(f"  * {w}")
    return "\n".join(lines)
