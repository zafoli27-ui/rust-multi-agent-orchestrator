# Specialized Skills Evaluation (`outreach-email` & `cv-review`)

Real A/B evaluation executed locally on **`qwen4-agent:stable`** (`qwen4-abliterated:iq4xs`, 56.4B IQ4_XS, `num_ctx=32768`, `think=low`, RX 7900 XT + ROCm 7.2) using strictly synthetic, anonymized profiles (`Alex Martin`, `Samira Benali`, `Jordan Lee`, `NorthGrid MSSP`, `Ville-Exemple`, `CloudPulse Tech`).

All runs were executed completely offline (`--no-web --no-dev`) so zero candidate data left the local machine.

---

## 1. Quantitative Summary — Pure Baseline vs. Skills Enabled

### Skill A: `outreach-email` (Anti-AI-Slop Outreach & Candidature Spontanée)

| Scenario | Mode | Latency | Speed | Tools Used | Draft Words | AI Slop Hits | Em-dashes | Audit Score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **EN — Tech/SaaS Blue Team (`CloudPulse Tech`)** | Pure baseline (no skill, no tools) | `9.80s` | `70.8 tok/s` | none | `424` (too long) | `0` | `6` | `7.4/10` (`NEEDS_POLISH`) |
| **EN — Tech/SaaS Blue Team (`CloudPulse Tech`)** | **`--skill outreach-email`** | `16.79s` | `69.2 tok/s` | `audit_ai_slop` | **`126`** | **`0`** | **`1`** | **`10.0/10` (`PASS`)** |
| **FR — MSSP / SOC (`NorthGrid MSSP`)** | **`--skill outreach-email`** | `23.35s` | `68.9 tok/s` | `audit_ai_slop` | **`125`** | **`0`** | `2` → tuned to `<=1` | **`9.4/10` (`PASS`)** |
| **FR — Municipal AD/IAM (`Ville-Exemple`)** | **`--skill outreach-email`** | `19.64s` | `69.1 tok/s` | `audit_ai_slop` | **`154`** | **`0`** | **`1`** | **`10.0/10` (`PASS`)** |

**Key qualitative gains observed:**
- Pure baseline invented details not provided in the prompt (e.g., claiming the candidate ran "tabletop-style drills") and wrote verbose 400+ word pitches with 6 em-dashes.
- With `outreach-email`, the model autonomously invoked `audit_ai_slop`, stayed strictly within `80–160` words, respected the target language end-to-end (including section headers), invented zero facts, adapted its angle to each organization type (MSSP triage, municipal service continuity & AD hardening, B2B SaaS automation), and flagged exact `[...]` items to personalize.

### Skill B: `cv-review` (Human Hiring-Manager + ATS Critical Audit)

| Scenario | Mode | Latency | Speed | Tools Used | Key Findings |
| --- | --- | --- | --- | --- | --- |
| **FR — Junior SOC / AD-IAM (7 clichés + date overlap)** | Pure baseline (no skill, no tools) | `58.21s` | `69.8 tok/s` | none | Caught slop & overlap, but inserted unverified Event IDs/tools in rewrites and had a minor tokenization glitch |
| **FR — Junior SOC / AD-IAM (7 clichés + date overlap)** | **`--skill cv-review`** | **`35.28s`** (-39%) | `68.3 tok/s` | `audit_ai_slop` | Deterministic audit (`2.4/10 HIGH_SLOP_RISK`, 7 clichés, 30.8% ATS coverage), flagged June–Aug 2025 vs Sept 2024–Oct 2025 overlap, flagged 121-word concision floor, strictly grounded `[à confirmer]` rewrites |
| **EN — Blue Team / IR (9 clichés + SIEM ×8 stuffing)** | **`--skill cv-review`** | `31.22s` | `68.2 tok/s` | `audit_ai_slop` | Deterministic audit (`1.0/10 HIGH_SLOP_RISK`, 9 clichés, 4 vague phrases, SIEM ×8 stuffing alert), separated verified strengths from missing IR keywords to confirm |

**Autonomous discovery bonus:** When `qwen-web` was run *without* `--skill` (while local MCP skill tools were available), `qwen4-agent:stable` autonomously called `list_skills` → `get_skill_instructions` → `audit_ai_slop` on every email and CV request.

---

## 2. Anonymized Sample Output — `outreach-email` (EN, Tech/SaaS)

> **Subject:** Spontaneous Application — Junior Blue Team & SecOps
>
> Hi [Name],
>
> I'm reaching out to ask whether CloudPulse Tech expects any junior Blue Team or SecOps openings in the coming months.
>
> I'm a junior security analyst and developer. I do hands-on Linux and Windows log triage, and I've built small Rust and Python CLI tools that parse JSON audit logs and enrich IOCs. I also documented incident containment playbooks in my home lab, which gave me practice with repeatable response steps rather than just theory.
>
> Would you be open to a 15-minute chat about upcoming roles? If you're not the right contact, could you point me to whoever handles early-career hiring?
>
> Best regards,
> Jordan Lee
> [email] | [phone]

- **Deterministic audit (`audit_ai_slop`, `mode=email`, `language=en`)**: `PASS — 10.0/10` (`119–126 words`, `0` clichés, `1` em-dash, `0` exclamation marks, varied sentence length `stddev=9.7`).

---

## 3. Anonymized Sample Output — `outreach-email` (FR, Municipal AD/IAM)

> **Objet :** Candidature spontanée — poste junior sécurité/IAM
>
> Bonjour [nom à compléter],
>
> Je m'adresse à l'équipe infrastructure et sécurité de Ville-Exemple pour savoir si un poste junior en sécurité ou en IAM est prévu cet été.
>
> J'ai passé un an en stage en soutien TI de niveau 2 et administration Windows Server : nettoyage des comptes inactifs dans Active Directory, revue des groupes privilégiés et des GPO de base, et écriture de scripts PowerShell pour l'accueil et le départ d'employés.
>
> Ces tâches m'ont donné une base concrète en gestion des accès et en durcissement d'Active Directory, que je souhaite appliquer dans un contexte municipal où la continuité de service compte.
>
> Seriez-vous disponible pour un échange de 10 à 15 minutes ? Si ce n'est pas la bonne personne, pourriez-vous m'indiquer qui contacter dans votre équipe ?
>
> Merci,
> Samira Benali
> [téléphone à compléter]

- **Deterministic audit (`audit_ai_slop`, `mode=email`, `language=fr`)**: `PASS — 10.0/10` (`140–154 words`, `0` clichés, `1` em-dash, `0` exclamation marks, `stddev=15.5`).

---

## 4. Anonymized Sample Findings — `cv-review` (FR, SOC / AD-IAM)

- **Audit score**: `2.4/10 (HIGH_SLOP_RISK)` — 7 clichés flagged (`dynamique et motivé`, `passionné par`, `monde en constante évolution`, `force de proposition`, `maîtrise parfaite`, `solutions robustes`, `à la pointe de l'innovation`), 3 vague phrases (`responsable de`, `participation à`, `diverses tâches`), `30.8%` target keyword coverage.
- **Inconsistency caught**: Stage `Juin 2025 – Août 2025` overlapping `Sept 2024 – Oct 2025` flagged explicitly for clarification.
- **Grounded rewrite example (zero hallucination)**:
  - *Before:* « Création de scripts PowerShell pour automatiser des tâches. »
  - *After:* « Automatisation de tâches récurrentes sous PowerShell `[métrique à confirmer : ex. nombre de scripts, temps gagné par semaine]`. »

---

## 5. Prompt Tuning Applied After Evaluation

1. Added explicit **full-response language consistency** to both `skills/outreach-email/SKILL.md` and `skills/cv-review/SKILL.md` so English prompts always get English section headers and tables.
2. Instructed `outreach-email` to use `|` or line breaks in signatures rather than extra em-dashes (`—`), keeping drafts strictly at `<= 1` em-dash.
3. Added explicit **date-overlap verification** to `skills/cv-review/SKILL.md` so overlapping internships/jobs are always flagged cleanly.
