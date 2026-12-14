# System Architecture & Trust Boundaries (`docs/ARCHITECTURE.md`)

This document describes the implemented architecture, data flows, and security trust boundaries of the `rust-multi-agent-orchestrator` Cargo workspace — a project focused on multi-agent orchestration, tool integration (SQLite, Typst, Telegram), and human-approved assisted job-application automation.

---

## 1. Topology & Execution Model

The system is intentionally split into two physical/network roles:

1. **Control Node (24/7 — ASUS ROG Laptop, Windows 11):**
   - Hosts all Rust agent binaries (`watchdog_bot.exe`, `job_agent.exe`, `chat_bot.exe`, `spontaneous_mail_agent.exe`) compiled from a single workspace (`Cargo.toml`, `resolver = "2"`), using pure-Rust TLS (`rustls`, zero OpenSSL).
   - Stores local operational state (`job_agent/memoire/jobs.db`, `spontaneous_mail_agent/data/spontaneous.db`), private context files (`job_agent/contexte/*`), and generated drafts (`job_agent/output/*.pdf`), all excluded from Git.
   - Runs `typst` locally as a detached child process (`CREATE_NO_WINDOW`) to compile ATS-friendly PDFs.
   - Reads local host telemetry (`sysinfo` for CPU/RAM/disk, `nvidia-smi` for RTX 2070 GPU metrics with Windows counter fallback or `indisponible`).
   - Optionally serves a local 8B Ollama model (`huihui_ai/qwen3-abliterated:8b`) as inference fallback.

2. **Remote Inference Node (`rx-node/` — Private Network, Ubuntu 24.04 LTS Desktop Tower, AMD Radeon RX 7900 XT 20 GB VRAM, ROCm 7.2):**
   - Exposed exclusively on the private LAN/VPN via `OLLAMA_URL` (generic example: `http://192.168.1.50:11434`) with UFW restricting TCP `11434` to the trusted control workstation (`rx-node/scripts/enable_ollama_lan_rog.sh --client-ip <TRUSTED_CLIENT_IPV4>`), `OLLAMA_NO_CLOUD=1`, Flash Attention, `q8_0` KV cache, `LLAMA_ARG_FIT_TARGET=2048` (2 GiB VRAM margin), `OLLAMA_NUM_PARALLEL=1`, and `qwen4-agent:stable` (`qwen4-abliterated:iq4xs`, `num_ctx = 32768`).
   - Accessed through the shared `ollama_client` crate, which probes `/api/tags` (3 s timeout), serializes requests between `job_agent` and `chat_bot` with an inter-process lock file, and automatically falls back to `OLLAMA_FALLBACK_URL` (`http://127.0.0.1:11434`, `huihui_ai/qwen3-abliterated:8b`, `num_ctx` capped at `8192`) if the tower is offline or busy.
   - Monitored separately from the local ROG fallback node by `watchdog_bot` via dual `/api/tags` probes.
   - Also houses the tower's local interactive CLI (`qwen-web`), MCP v2.3 server (`qwen-research-mcp` exposing 15 tools across runtime introspection, SSRF-protected web research, sandboxed development, and local anti-AI-slop auditing), and canonical bilingual skills (`rx-node/skills/outreach-email/` and `rx-node/skills/cv-review/`, evaluated in `rx-node/docs/SKILLS_EVALUATION.md`). See `rx-node/README.md` for full node details.

---

## 2. Trust Boundaries & Data Flows

```mermaid
flowchart TB
    subgraph ZoneUntrusted["Trust Zone 0 — Untrusted External Inputs"]
        FEEDS["Public Job Feeds<br/>(Job Bank QC, Jobillico, Remotive, Adzuna)"]
        LLM["LLM Backend<br/>(Remote RX 7900 XT Ollama / Local 8B / Gemini)"]
    end

    subgraph ZoneRust["Trust Zone 1 — Deterministic Rust Control Plane"]
        AUTH["Telegram Auth Gate<br/>(exact i64 chat_id + user_id)"]
        PRE["Pre-LLM Deterministic Filters<br/>(is_location_allowed, is_off_topic_role)"]
        SAN["Prompt Sanitizer<br/>(neutralizes &lt;OFFRE_EXTERNE_NON_FIABLE&gt;)"]
        SKL["skill_loader (pure std)<br/>(runtime only, enabled, max_chars, anti-override)"]
        VAL["cv_validator<br/>(factual diff vs cv_master.json)"]
        TYP["Typst Compiler<br/>(CREATE_NO_WINDOW, temp JSON cleaned)"]
        PDFCHK["PDF Structural Inspector<br/>(%PDF-, %%EOF, page cap, ATS text & headings)"]
        SQL[("SQLite jobs.db & cv_registry<br/>(dedup, backup/restore, draft lock)")]
    end

    subgraph ZonePrivate["Trust Zone 2 — Local Private Files (Git-Ignored)"]
        ENV[".env (tokens, IDs, URLs)"]
        MASTER["cv_master.json + profil/criteres/instructions.md"]
    end

    subgraph ZoneHuman["Trust Zone 3 — Human Operator (Telegram)"]
        OP["Operator Review & Explicit Confirmation"]
    end

    FEEDS -->|"Raw HTML / JSON"| PRE
    PRE -->|"Allowed offers only"| SAN
    SAN -->|"Delimited untrusted block"| LLM
    MASTER -->|"Verified facts only"| VAL
    SKL -->|"Low-priority style/method block"| LLM
    LLM -->|"JSON tailoring patch / letter draft"| VAL
    VAL -->|"Rejected -> deterministic fallback or Err"| TYP
    TYP -->|"Compiled PDF"| PDFCHK
    PDFCHK -->|"Valid PDF -> lock status='brouillon'"| SQL
    SQL -->|"Draft PDFs + metadata"| OP
    OP <-->|"Commands & 2-step confirmations"| AUTH
    ENV -. "Loaded in memory; never logged" .-> AUTH
```

---

## 3. Security & Reliability Controls by Boundary

### Boundary A — Telegram Operator Interface (`chat_bot`, `job_agent`, `watchdog_bot`)
- **Strict numeric identity check:** Every incoming `message` and `callback_query` is validated against `TELEGRAM_CHAT_ID` (`i64`) and, when configured, `TELEGRAM_USER_ID` (`i64`, `from.id`). Unauthorized updates are rejected and logged using numeric IDs only (never message bodies or tokens).
- **Two-step confirmation for sensitive operations:** `watchdog_bot` requires explicit confirmation callbacks before stopping/restarting an agent, shutting down itself, or running `scripts/push_github.ps1`.
- **Sanitized network diagnostics:** All `reqwest::Error` failures pass through `sanitize_reqwest_error()` (HTTP status or category only) so Bot API URLs containing tokens are never written to `stderr` or Telegram.
- **Polling resilience:** HTTP and JSON decode errors trigger explicit `tokio::time::sleep` backoff instead of spinning CPU loops.

### Boundary B — Untrusted External Job Data -> LLM
- **Pre-LLM deterministic gating:** `is_location_allowed()` and `is_off_topic_role()` cap out-of-region or off-topic postings before spending LLM tokens.
- **Delimiter isolation:** External offer fields (`title`, `company`, `location`, `salary`, `description`, `matched_skills`) are passed through `sanitize_untrusted_offer_text()` to neutralize any embedded `<OFFRE_EXTERNE_NON_FIABLE>` or `</OFFRE_EXTERNE_NON_FIABLE>` tags before wrapping them inside that delimiter block.
- **Non-negotiable priority hierarchy:**
  `1. Security & Authorization > 2. User Instructions > 3. Factual Accuracy > 4. Style`
- **Hybrid routing & serialization (`ollama_client`):**
  - Uses native Ollama `POST /api/chat` (`stream: false`, `options.num_ctx = 16384`, `OLLAMA_TIMEOUT_SECS = 300`, `think: false` + `temperature: 0` for `offer_extraction`/scoring, `think: "medium"`/`"high"` for document drafting and complex `chat_bot` queries).
  - Runs a 3 s `/api/tags` probe before every request and uses an atomic inter-process lock file (`create_new`, stale-lock recovery) so `job_agent` and `chat_bot` never send concurrent requests to the primary tower (`OLLAMA_NUM_PARALLEL=1`).
  - Automatically falls back to the local ROG node (`OLLAMA_FALLBACK_URL`, default `http://127.0.0.1:11434`) without logging private LAN IP addresses.
- **Runtime skill isolation (`skill_loader`):**
  - `skills/registry.toml` separates `scope = "dev"` (never injected into bots) from `scope = "runtime"`.
  - `watchdog_bot` loads no LLM skills.
  - `skill_loader` strips YAML frontmatter, drops hostile override patterns (`<active_skill`, `overrides host rules`, `ignore previous instructions`, `bypass security`), rejects path traversal (`..` / absolute paths), enforces `max_chars` caps, and always appends the skill block **after** security and task instructions.

### Boundary C — LLM Output -> Typst PDF -> Operator Draft Lock
- **Factual master separation:** Fixed CV facts (identity, employers, titles, dates, education, verified skills) come exclusively from `job_agent/contexte/cv_master.json`. The LLM only produces a small JSON tailoring patch (summary and ordering) or cover letter paragraphs.
- **Deterministic factual validator (`cv_validator`):**
  - Compares every skill, employer, job title, diploma, and date range in `CvData` against `cv_master.json`.
  - Scans CV free-text fields and cover letter paragraphs for unsourced certifications (e.g., `CISSP`, `Security+`, `OSCP`, `AWS`, `IBM`, etc.), fabricated years, or unknown past employers.
  - On violation, rejects the LLM output and falls back to verified `cv_master.json` content (re-validating before compilation).
- **Post-compilation PDF structural validator (`cv_validator::inspect_pdf_file`):**
  - Verifies `%PDF-` header, `%%EOF` trailer, and minimum file size (`>= 25 KB` CV, `>= 12 KB` letter).
  - Counts real PDF pages and rejects layout overflow (`> 2` pages for CV, `> 1` page for cover letter).
  - Decompresses Typst `FlateDecode` streams and decodes `ToUnicode` CMaps in pure Rust to confirm ATS-extractable text and expected section headings (`RÉSUMÉ PROFESSIONNEL` / `FORMATION` / `Objet`, etc.). Defective PDFs are deleted immediately.
- **Draft lock (`STATUS_DRAFT = "brouillon"`):**
  - Prepared applications are stored with status `brouillon`.
  - `check_external_submission_gate(status, explicit_telegram_confirmation)` blocks any external submission unless the record is in `brouillon` **and** explicit Telegram confirmation has been granted.

### Boundary D — Local Persistence, Child Processes & Git OpSec
- **SQLite integrity:** Normalized FNV-1a deduplication key `(company, title, location)` collapses duplicate job postings; `backup_to_path()` (with `PRAGMA wal_checkpoint(FULL)`) and `restore_from_backup()` enable clean external backups outside the repository.
- **Detached Windows child processes:** All child commands (`chat_bot.exe`, `job_agent.exe`, `typst`, `nvidia-smi`, PowerShell helper scripts) use `CREATE_NO_WINDOW` (`0x08000000`). `watchdog_bot` enforces a 60 s timeout on `scripts/push_github.ps1`.
- **Secret-free Git hygiene:** `.gitignore` and `scripts/push_github.ps1` (including `-CheckOnly` mode) block `.env`, private context files, SQLite databases, generated PDFs, and token regex matches. When `GITHUB_TOKEN` is used for non-interactive push, it is passed via temporary `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0` environment variables cleared in a `finally` block (never via process `argv`).
