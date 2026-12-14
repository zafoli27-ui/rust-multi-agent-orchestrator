"""Unit & MCP integration tests for specialized skills (outreach-email, cv-review) and anti-AI-slop auditing."""

from __future__ import annotations

import asyncio

import pytest

from qwen_web_research.agent import ResearchAgent
from qwen_web_research.skills import (
    analyze_text_quality,
    discover_skills,
    format_audit_report,
    get_skill_instructions_text,
    list_skills_text,
)


def test_discover_and_load_skills() -> None:
    skills = discover_skills()
    assert "outreach-email" in skills
    assert "cv-review" in skills
    assert skills["outreach-email"].rubric["mode"] == "email"
    assert skills["cv-review"].rubric["mode"] == "cv"

    listing = list_skills_text()
    assert "outreach-email" in listing and "cv-review" in listing

    instr = get_skill_instructions_text("outreach-email")
    assert "Zéro AI Slop" in instr and "Evaluation Rubric" in instr


def test_audit_detects_french_and_english_ai_slop() -> None:
    slop_fr = (
        "Bonjour, j'espère que ce courriel vous trouve bien ! "
        "Passionné par la cybersécurité et dynamique et motivé, je me permets de vous soumettre ma candidature "
        "au cœur de votre entreprise innovante à la pointe de l'innovation ! "
        "Fort d'une solide expérience, je serais un atout majeur face aux enjeux cruciaux du paysage numérique."
    )
    res_fr = analyze_text_quality(slop_fr, language="fr", mode="email")
    assert res_fr["verdict"] == "HIGH_SLOP_RISK"
    assert len(res_fr["slop_hits"]) >= 5
    assert res_fr["naturalness_score_10"] <= 5.0

    slop_en = (
        "I hope this email finds you well! I am writing to express my keen interest in joining your cutting-edge team. "
        "As a results-driven professional passionate about cybersecurity with a proven track record, "
        "I am thrilled to delve into this ever-evolving landscape and leverage my robust skills for synergy!"
    )
    res_en = analyze_text_quality(slop_en, language="en", mode="email")
    assert res_en["verdict"] == "HIGH_SLOP_RISK"
    assert len(res_en["slop_hits"]) >= 6
    assert res_en["naturalness_score_10"] <= 5.0


def test_audit_passes_clean_human_email() -> None:
    clean_fr = (
        "Objet : Candidature spontanée — Analyste SOC junior / automatisation\n\n"
        "Bonjour [Nom du responsable],\n\n"
        "Je vous écris concernant votre équipe SOC. En pratique, je travaille sur l'analyse de journaux "
        "Windows et Linux, le triage d'alertes SIEM et l'écriture de scripts Python et PowerShell pour "
        "automatiser la collecte de preuves et réduire les vérifications manuelles.\n\n"
        "Lors de mon dernier projet, j'ai monté un laboratoire Active Directory avec journalisation Sysmon "
        "et règles Sigma pour documenter des scénarios d'élévation de privilèges et de confinement.\n\n"
        "Si vous cherchez un profil opérationnel dès [mois], seriez-vous disponible pour un bref échange "
        "de 15 minutes la semaine prochaine ?\n\n"
        "Cordialement,\nAlex Martin"
    )
    res = analyze_text_quality(clean_fr, language="fr", mode="email")
    assert res["verdict"] == "PASS"
    assert res["slop_hits"] == []
    assert res["naturalness_score_10"] >= 9.0
    assert 80 <= res["word_count"] <= 160


def test_audit_cv_vague_phrases_and_ats_keywords() -> None:
    cv_sample = (
        "Expérience:\n"
        "- Responsable de la sécurité réseau et participation à diverses tâches.\n"
        "- Maîtrise parfaite des solutions robustes en Active Directory et PowerShell.\n"
        "- SIEM SIEM SIEM SIEM SIEM SIEM SIEM triage de logs.\n"
    )
    res = analyze_text_quality(
        cv_sample,
        language="fr",
        mode="cv",
        target_keywords=["SIEM", "Active Directory", "PowerShell", "MITRE ATT&CK", "EDR"],
    )
    assert len(res["vague_cv_hits"]) >= 2
    assert len(res["slop_hits"]) >= 2
    ats = res["ats_keywords"]
    assert ats is not None
    assert "SIEM" in ats["present"]
    assert "MITRE ATT&CK" in ats["missing_to_verify_with_candidate"]
    assert any("SIEM" in s for s in ats["stuffing_warnings"])
    formatted = format_audit_report(res)
    assert "ATS Keyword Coverage" in formatted and "Keyword stuffing alerts" in formatted


def test_mcp_skill_tools_and_agent_skill_injection() -> None:
    async def _run() -> None:
        async with ResearchAgent(web_enabled=False, dev_enabled=False, active_skill="outreach-email") as agent:
            assert "Active Specialized Skill: `outreach-email`" in agent.messages[0]["content"]
            r_list = await agent._call_mcp_tool("list_skills", {})
            assert "outreach-email" in r_list and "cv-review" in r_list

            r_instr = await agent._call_mcp_tool("get_skill_instructions", {"skill_name": "cv-review"})
            assert "Lecture humaine" in r_instr and "ATS" in r_instr

            r_audit = await agent._call_mcp_tool(
                "audit_ai_slop",
                {"text": "I hope this email finds you well! I am thrilled to delve into synergy.", "mode": "email"},
            )
            assert "HIGH_SLOP_RISK" in r_audit

            agent.set_skill("cv-review")
            assert "Active Specialized Skill: `cv-review`" in agent.messages[0]["content"]
            agent.set_skill("off")
            assert agent.active_skill is None
            with pytest.raises(ValueError):
                agent.set_skill("nonexistent-skill")

    asyncio.run(_run())
