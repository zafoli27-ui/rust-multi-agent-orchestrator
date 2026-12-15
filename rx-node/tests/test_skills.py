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
    # Verify spontaneous_mail_agent 2400-char prefix covers all aligned rules
    prefix = skills["outreach-email"].instructions[:2400]
    for marker in (
        "Présentation directe du candidat en premier",
        "recruiter_name",
        "CV déjà en pièce jointe",
        "répondre par courriel",
        "Zéro numéro de téléphone",
        "Montréal / Québec / Canada",
    ):
        assert marker in prefix

    policy = skills["outreach-email"].rubric["policy"]
    assert skills["outreach-email"].rubric["version"] == "1.1.0"
    assert policy["candidate_first_opening"] is True
    assert policy["cv_already_attached"] is True
    assert policy["email_reply_closing"] is True
    assert policy["forbid_phone_numbers"] is True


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
    assert res["policy_violations"] == []
    assert res["naturalness_score_10"] >= 9.0
    assert 80 <= res["word_count"] <= 160


def test_audit_flags_attachment_contradictions_and_phone_numbers() -> None:
    bad_fr = (
        "Objet : Candidature spontanée SOC junior\n\n"
        "Bonjour Camille,\n\n"
        "Je suis candidat en cybersécurité basé à Montréal et disponible en télétravail au Canada. "
        "Je travaille sur Active Directory, Python et l'analyse de journaux Sysmon. "
        "Je peux vous envoyer mon CV si cela correspond à vos besoins.\n\n"
        "Vous pouvez me joindre au 514-555-0199 ou répondre à ce courriel.\n\n"
        "Cordialement,\nAlex Martin"
    )
    res_fr = analyze_text_quality(bad_fr, language="fr", mode="email")
    assert res_fr["verdict"] != "PASS"
    assert len(res_fr["policy_violations"]) >= 2
    assert "Flagged outreach policy violations" in format_audit_report(res_fr)

    bad_en = (
        "Subject: Junior Blue Team & Automation Application\n\n"
        "Hello Taylor,\n\n"
        "I am finishing my B.Sc. in Montreal and available across Quebec or Canada remote. "
        "I build Rust and Python security automation tools and analyze Windows logs. "
        "I can send my resume upon request. Call (438) 555-0123 anytime.\n\n"
        "Regards,\nAlex Martin"
    )
    res_en = analyze_text_quality(bad_en, language="en", mode="email")
    assert res_en["verdict"] != "PASS"
    assert len(res_en["policy_violations"]) >= 2

    clean_linkedin_fr = (
        "Objet : Candidature spontanée — Analyste SOC junior / Automatisation\n\n"
        "Bonjour Camille,\n\n"
        "Je suis finissant en informatique à Montréal, disponible au Québec et en télétravail au Canada pour un poste d'analyste SOC junior. "
        "En parallèle de mes études, j'ai monté un laboratoire Active Directory avec journalisation Sysmon et écrit des outils d'automatisation en Python et Rust pour corréler des journaux d'authentification.\n\n"
        "Votre récente publication LinkedIn sur le renforcement de votre équipe SOC rejoint directement ce travail de terrain. "
        "Vous trouverez mon CV ci-joint pour plus de détails sur mes projets.\n\n"
        "N'hésitez pas à me répondre directement par courriel si mon profil retient votre attention.\n\n"
        "Cordialement,\nAlex Martin\nalex.martin@example.com"
    )
    res_ok = analyze_text_quality(clean_linkedin_fr, language="fr", mode="email")
    assert res_ok["verdict"] == "PASS"
    assert res_ok["policy_violations"] == []
    assert res_ok["slop_hits"] == []
    assert res_ok["naturalness_score_10"] >= 9.0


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
