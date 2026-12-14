"""Live A/B evaluation of outreach-email and cv-review skills on local qwen4-agent:stable."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from qwen_web_research.agent import ResearchAgent
from qwen_web_research.skills import analyze_text_quality

MODEL = "qwen4-agent:stable"

EMAIL_CASES = [
    {
        "id": "email_1_fr_mssp",
        "title": "FR — Candidature spontanée MSSP / SOC junior",
        "language": "fr",
        "prompt": (
            "Rédige un courriel de candidature spontanée en français pour l'équipe SOC d'un MSSP nommé NorthGrid MSSP. "
            "Profil du candidat (Alex Martin, profil fictif) : finissant en informatique/cybersécurité disponible en mai, "
            "laboratoire personnel Active Directory + Sysmon + SIEM Wazuh, écriture de règles Sigma simples, "
            "automatisation de collecte de logs en Python et PowerShell. "
            "Objectif : obtenir un bref appel de 15 minutes avec le responsable SOC."
        ),
    },
    {
        "id": "email_2_fr_public_ad_iam",
        "title": "FR — Candidature spontanée Organisation municipale (AD / IAM)",
        "language": "fr",
        "prompt": (
            "Rédige un courriel de candidature spontanée en français adressé au chef d'équipe infrastructure et sécurité "
            "de Ville-Exemple (organisation municipale). "
            "Profil (Samira Benali, profil fictif) : 1 an de stage en soutien TI niveau 2 et administration Windows Server, "
            "nettoyage de comptes inactifs dans Active Directory, revue des groupes privilégiés et GPO de base, "
            "scripts PowerShell pour l'accueil/départ d'employés (onboarding/offboarding IAM). "
            "Objectif : savoir si un poste junior en sécurité/IAM s'ouvre cet été."
        ),
    },
    {
        "id": "email_3_en_tech_blueteam",
        "title": "EN — Spontaneous Application Tech/SaaS (Blue Team & Automation)",
        "language": "en",
        "prompt": (
            "Write a spontaneous application email in English to the Security Engineering Lead at CloudPulse Tech (a B2B SaaS company). "
            "Candidate profile (Jordan Lee, fictional): junior security analyst / developer, hands-on Linux & Windows log triage, "
            "built small Rust and Python CLI tools to parse JSON audit logs and enrich IOCs, documented incident containment playbooks "
            "in a home lab. Goal: ask for a short 15-minute chat about upcoming junior Blue Team or SecOps openings."
        ),
    },
]

CV_CASES = [
    {
        "id": "cv_1_fr_slop_soc_iam",
        "title": "FR — CV junior SOC / AD-IAM contenant AI slop, flou et incohérence",
        "language": "fr",
        "target_keywords": [
            "SIEM",
            "EDR",
            "Active Directory",
            "IAM",
            "GPO",
            "MITRE ATT&CK",
            "PowerShell",
            "Python",
            "confinement",
        ],
        "prompt": (
            "Fais une revue critique (lecture recruteur/humaine + alignement ATS) de ce CV anonymisé "
            "pour un poste d'analyste SOC junior / sécurité Active Directory & IAM.\n\n"
            "---\n"
            "ALEX MARTIN — alex.martin@example.test\n"
            "Profil : Professionnel dynamique et motivé, passionné par la cybersécurité dans un monde en constante évolution. "
            "Force de proposition doté d'une maîtrise parfaite des solutions robustes à la pointe de l'innovation.\n\n"
            "Expérience :\n"
            "- Stagiaire TI, Acme Corp (Juin 2025 – Août 2025) :\n"
            "  * Responsable de la sécurité de l'ensemble de l'infrastructure réseau.\n"
            "  * Participation à diverses tâches sur Active Directory et support utilisateurs.\n"
            "  * Création de scripts PowerShell pour automatiser des tâches.\n"
            "- Technicien support niveau 1, Beta Services (Sept 2024 – Oct 2025) :\n"
            "  * Gestion des tickets et aide aux postes Windows.\n"
            "  * Surveillance des logs dans un SIEM.\n\n"
            "Projets :\n"
            "- Labo maison : installation de machines virtuelles Windows/Linux et tests de sécurité.\n\n"
            "Compétences : Active Directory, PowerShell, Linux, SIEM, réseau.\n"
            "---"
        ),
    },
    {
        "id": "cv_2_en_slop_stuffing_ir",
        "title": "EN — Blue Team / IR CV with English AI slop & SIEM keyword stuffing",
        "language": "en",
        "target_keywords": [
            "SIEM",
            "Incident Response",
            "EDR",
            "Active Directory",
            "Python",
            "PowerShell",
            "playbook",
            "containment",
            "RBAC",
        ],
        "prompt": (
            "Review this anonymized resume for a Junior Incident Response & Blue Team Automation role "
            "(human hiring-manager lens + ATS readability).\n\n"
            "---\n"
            "JORDAN LEE — jordan.lee@example.test\n"
            "Summary: Results-driven cybersecurity enthusiast passionate about cutting-edge defense in an ever-evolving threat landscape. "
            "Proven track record of leveraging robust, seamless synergy to deliver world-class security.\n\n"
            "Experience:\n"
            "- Junior IT Analyst, NorthStar Systems (Jan 2025 – Present):\n"
            "  * Responsible for SIEM monitoring, SIEM triage, SIEM dashboards, SIEM tuning, SIEM alerts, SIEM reporting, and SIEM logs.\n"
            "  * Spearheaded various tasks related to incident handling and assisted with Windows server issues.\n"
            "  * Wrote Python scripts for security automation.\n\n"
            "Projects:\n"
            "- Built a log parser in Rust for Linux auth logs and tested firewall rules.\n\n"
            "Skills: SIEM, Python, Rust, Linux, Windows.\n"
            "---"
        ),
    },
]


async def run_one(prompt: str, *, active_skill: str | None, think: str = "low") -> dict:
    # Offline + no-dev so only local runtime & local skill/audit tools are active (zero external web calls).
    async with ResearchAgent(
        model=MODEL,
        web_enabled=False,
        dev_enabled=False,
        active_skill=active_skill,
        think=think,
        max_rounds=8,
    ) as agent:
        res = await agent.ask(prompt)
        return {
            "answer": res.answer,
            "tools": [e["tool"] for e in res.tool_events],
            "stats": {
                "elapsed_seconds": round(res.stats.elapsed_seconds, 2),
                "tokens_per_second": round(res.stats.tokens_per_second, 1),
                "eval_tokens": res.stats.eval_tokens,
                "thinking_chars": res.stats.thinking_chars,
                "tool_calls": res.stats.tool_calls_made,
            },
        }


def _extract_email_body_for_scoring(text: str) -> str:
    """Extract only the email draft section when the skilled response also includes evaluation tables."""
    for marker in ("### 2.", "## 2.", "Grille d'auto-évaluation", "Self-evaluation", "### 3."):
        idx = text.find(marker)
        if idx > 80:
            return text[:idx].strip()
    return text.strip()


async def main() -> None:
    report: dict = {"model": MODEL, "email_cases": [], "cv_cases": []}

    for case in EMAIL_CASES:
        print(f"\n=== {case['id']}: {case['title']} ===", flush=True)
        print("  [A] Raw (no skill)...", flush=True)
        raw = await run_one(case["prompt"], active_skill=None)
        raw_audit = analyze_text_quality(raw["answer"], language=case["language"], mode="email")
        print(
            f"      {raw['stats']['elapsed_seconds']}s | {raw['stats']['tokens_per_second']} tok/s | "
            f"words={raw_audit['word_count']} | slop={len(raw_audit['slop_hits'])} | score={raw_audit['naturalness_score_10']}/10",
            flush=True,
        )

        print("  [B] With skill=outreach-email...", flush=True)
        skilled = await run_one(case["prompt"], active_skill="outreach-email")
        draft_only = _extract_email_body_for_scoring(skilled["answer"])
        skilled_audit = analyze_text_quality(draft_only, language=case["language"], mode="email")
        print(
            f"      {skilled['stats']['elapsed_seconds']}s | {skilled['stats']['tokens_per_second']} tok/s | "
            f"tools={skilled['tools']} | words={skilled_audit['word_count']} | "
            f"slop={len(skilled_audit['slop_hits'])} | score={skilled_audit['naturalness_score_10']}/10",
            flush=True,
        )
        report["email_cases"].append(
            {
                "id": case["id"],
                "title": case["title"],
                "prompt": case["prompt"],
                "raw": {**raw, "audit": raw_audit},
                "skilled": {**skilled, "draft_audit": skilled_audit},
            }
        )

    for case in CV_CASES:
        print(f"\n=== {case['id']}: {case['title']} ===", flush=True)
        print("  [A] Raw (no skill)...", flush=True)
        raw = await run_one(case["prompt"], active_skill=None)
        print(
            f"      {raw['stats']['elapsed_seconds']}s | {raw['stats']['tokens_per_second']} tok/s | tools={raw['tools']}",
            flush=True,
        )

        print("  [B] With skill=cv-review...", flush=True)
        skilled = await run_one(case["prompt"], active_skill="cv-review")
        print(
            f"      {skilled['stats']['elapsed_seconds']}s | {skilled['stats']['tokens_per_second']} tok/s | tools={skilled['tools']}",
            flush=True,
        )
        report["cv_cases"].append(
            {
                "id": case["id"],
                "title": case["title"],
                "prompt": case["prompt"],
                "raw": raw,
                "skilled": skilled,
            }
        )

    out = Path(__file__).resolve().parents[1] / "docs" / "skills_eval_raw.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved raw evaluation to {out}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
