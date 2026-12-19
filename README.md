# Rust Multi-Agent Orchestrator

A 100% Rust Cargo workspace dedicated to learning multi-agent orchestration, tool integration (**SQLite**, **Typst**, **Telegram**), and human-approved assisted job-application automation — running lightweight Telegram-controlled agents 24/7 on a Windows host while delegating LLM inference to a remote GPU server (with local fallback) and enforcing deterministic factual validation.

---

## Problem Solved

Personal automation agents running on a single laptop face three practical constraints:

1. **Hardware limits:** Running an always-on control plane alongside a large local LLM quickly exhausts 8 GB VRAM / 16 GB RAM.
2. **LLM unreliability:** Small local models (8B) can hallucinate certifications, alter dates, or follow prompt injections embedded in untrusted web feeds.
3. **Operational risk:** Bots with shell or external-submission access can leak tokens, overwrite files, or act externally without operator review.

This workspace addresses those constraints by separating a **low-footprint Rust control node** from a **remote GPU inference node**, enforcing **deterministic Rust validation gates** around every untrusted input and LLM output, and locking all prepared applications in **`brouillon` (draft)** status until explicit Telegram confirmation.

---

## Two-Node Hybrid Architecture

```mermaid
flowchart LR
    subgraph Operator["Operator"]
        TG["Telegram Client<br/>(strict i64 chat_id + user_id)"]
    end

    subgraph ControlNode["Control Node (24/7) — ASUS ROG Laptop (Windows 11)"]
        WB["watchdog_bot<br/>Supervision · Metrics · Process Control"]
        JA["job_agent<br/>Job Scan · SQLite · cv_validator · Typst"]
        CB["chat_bot<br/>Local/Remote LLM Chat"]
        SL["skill_loader<br/>Pure-std runtime skills (dev excluded)"]
        DB[("SQLite jobs.db<br/>+ cv_registry")]
        LOC["Local Ollama Fallback<br/>NVIDIA RTX 2070 (8 GB VRAM)<br/>8B Q4_K_M"]
    end

    subgraph InferenceNode["Remote Inference Node — Private Network"]
        REM["Ollama / LLM Server<br/>AMD Radeon RX 7900 XT (20 GB VRAM)"]
    end

    TG <--> WB
    TG <--> JA
    TG <--> CB
    WB -. "CREATE_NO_WINDOW" .-> JA
    WB -. "CREATE_NO_WINDOW" .-> CB
    WB -. "nvidia-smi / OLLAMA_URL probe" .-> LOC
    WB -. "OLLAMA_URL probe" .-> REM
    SL --> JA
    SL --> CB
    JA <--> DB
    JA -->|"OLLAMA_URL / GEMINI"| REM
    JA -. "Fallback" .-> LOC
    CB -->|"OLLAMA_URL"| REM
    CB -. "Fallback" .-> LOC
```

- **Control Node (ASUS ROG laptop, Windows 11, Intel CPU, 16 GB RAM, NVIDIA RTX 2070 8 GB VRAM):** Executes `watchdog_bot`, `job_agent`, and `chat_bot` as native Rust binaries, reads local GPU metrics via `nvidia-smi` (with Windows GPU counter fallback or `indisponible`), compiles PDFs with Typst, and can run a local 8B Ollama model as fallback.
- **Remote Inference Node (`rx-node/` — Ubuntu 24.04 LTS tower, AMD Radeon RX 7900 XT 20 GB VRAM, ROCm 7.2):** Serves `qwen4-agent:stable` (`qwen4-abliterated:iq4xs`, 56.4B IQ4_XS, `num_ctx = 32768`, `OLLAMA_NO_CLOUD=1`) over a UFW-restricted private LAN via `OLLAMA_URL`, and includes the tower's local CLI (`qwen-web`), MCP v2.3 server (`qwen-research-mcp`, 15 tools), systemd/Modelfile templates, and bilingual anti-AI-slop skills (`outreach-email`, `cv-review`). No Telegram control agents run on the inference tower.

For detailed trust boundaries, data flows, and threat controls, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [rx-node/README.md](rx-node/README.md).

---

## Delivered & Tested Capabilities

All seven crates live in a single Cargo workspace (`Cargo.toml`, `resolver = "2"`, single root `Cargo.lock`):

| Crate | Type | Implemented & Tested Scope |
| :--- | :--- | :--- |
| **`agent_common`** | Library | Shared internal library eliminating cross-agent duplication: workspace-root `.env` resolution & override reloading independent of `cwd` (`resolve_workspace_env_path`, `reload_workspace_env`, `read_workspace_env_var`), read-only pure-Rust TLS (`rustls` + `EXAMINE INBOX`) IMAP ATS OTP extractor (4–8 digits, filtered by `otp_domain_hint` + `otp_requested_at` within a 5-minute window), and read-only SQLite helper (`read_top_job_companies`) reading top-scored employers from `job_agent/memoire/jobs.db`. |
| **`ollama_client`** | Library | Shared native Ollama `/api/chat` client (`stream: false`, `options.num_ctx = 16384`, `OLLAMA_TIMEOUT_SECS = 300`, task-specific `think` levels: `false` with `temperature: 0` for structured extraction, `"medium"`/`"high"` for generation and complex chat). Runs a 3 s `/api/tags` health probe before each request, serializes access to the RX 7900 XT primary node (`OLLAMA_NUM_PARALLEL=1`) via an atomic inter-process lock file with stale-lock recovery, and automatically falls back to `OLLAMA_FALLBACK_URL` (`http://127.0.0.1:11434`, `huihui_ai/qwen3-abliterated:8b`, `num_ctx` capped at `8192`) when the primary tower is offline or busy. |
| **`watchdog_bot`** | Binary (`watchdog_bot.exe`) | Interactive Telegram supervisor (`editMessageText` in-place menus, no history deletion). Strict `i64` `chat_id` + optional `user_id` auth on messages and callbacks. Two-step Telegram confirmation before agent stop/restart (`chat_bot`, `job_agent`, `spontaneous_mail_agent`), watchdog shutdown, or GitHub push. Real system telemetry (`sysinfo` CPU/RAM/disk, parsed `nvidia-smi` with Windows counter fallback / `indisponible`, separate `/api/tags` status probes for the RX 7900 XT primary node and the ROG local fallback node, plus live PID status in `/status` and `/perf`). Detached process launch (`CREATE_NO_WINDOW`), initial network retry loop for Windows boot resilience, and 60 s timeout on `scripts/push_github.ps1`. |
| **`job_agent`** | Binary (`job_agent.exe`) | Source of truth for job offers and exclusive controller of `rx-node/ats_worker`. Multi-source QC/CA public job collection (Job Bank QC, Jobillico QC, Remotive filtered, optional Adzuna) with deterministic geo and off-topic pre-filters before any LLM call. Local SQLite persistence (`jobs.db`) with normalized `(company, title, location)` deduplication, backup/restore helpers, `cv_registry` deterministic CV reuse (`>= 75%` ATS overlap or matching job family, invalidated via `template_hash`), ATS submission tracking (`ats_enqueued` -> `ats_submitted` / `ats_failed`), and persistent `agent_settings` + `auto_apply_log` tables managed via Telegram `/options`. Prompt-injection delimiter sanitization (`<OFFRE_EXTERNE_NON_FIABLE>`). Native Ollama routing via `ollama_client`, master-data separation (`cv_master.json`), deterministic `cv_validator` factual & temporal checks, post-compilation Typst PDF structural checks (`inspect_pdf_file`), and remote `ats_worker` orchestration (`/apply_portals [N]` selecting exclusively top-scored direct offers from `jobs.db`, prioritizing offer-specific Typst CVs validated by `cv_validator::inspect_pdf_file` with clean FR/EN static fallback, 10 s background monitor on `GET /jobs/status` handling `needs_human_captcha` (`Wake up, we need help!` + noVNC), non-blocking ~90 s `needs_otp` IMAP relay via `agent_common` with `otp_domain_hint`/`otp_requested_at`, and `awaiting_submit_approval` PNG screenshot + `warnings` human approval). |
| **`spontaneous_mail_agent`** | Binary (`spontaneous_mail_agent.exe`) | Pure-Rust TLS (`rustls` only — zero OpenSSL) **100% direct-email** spontaneous outreach agent controlled on Telegram (`/start`, `/hunt [N]`, `/hunt_posts [N]`, `/hunt_from_jobs [N]`, `/discover`, `/add`, `/queue`, `/options`, `/check_mail`, `/test_mail`, `/stats`). Dedicated SQLite store (`spontaneous_mail_agent/data/spontaneous.db`) with `UNIQUE(domain)` + email deduplication, passive `portal_only` tracing (never sent to `ats_worker`), persistent `spontaneous_settings`, `send_log`, and `imap_seen_uids`. Configurable multi-source search backend (`SEARXNG_URL` > `BRAVE_SEARCH_API_KEY` > automatic DDG+Bing fallback) with `time_range=month` on `/hunt_posts`, `/hunt_from_jobs [N]` feeding directly from top-scored `job_agent` employers via `agent_common::read_top_job_companies` to hunt recruiter/HR/IT-manager emails, strict IT/cyber + Quebec/Canada relevance gate rejecting off-topic `.com` domains and US `W2`/`C2C`/`USC`/`GC` staffing posts, manual hop-by-hop SSRF-safe redirect follower (<= 4 hops), automatic FR/EN detection, real DNS MX lookups (`hickory-resolver`), zero-AI-slop FR/EN drafting via `ollama_client` (zero phone numbers, deterministic email-only signature), strict FR/EN master CV PDF resolution (`SPONTANEOUS_CV_PATH_FR` / `SPONTANEOUS_CV_PATH_EN` / `spontaneous_mail_agent/cv/`), progressive FIFO sender for `approved` emails, Gmail SMTPS (`lettre` `tokio1-rustls-tls`), and 5-minute `async-imap` (`rustls` + `mail-parser`) inbox watcher. |
| **`chat_bot`** | Binary (`chat_bot.exe`) | Telegram conversational client routed through `ollama_client` (primary RX 7900 XT with automatic ROG local fallback, adaptive `think: "medium"`/`"high"`, 20-message sliding history, `/info` reporting primary/fallback models and last route, `/clear`, `/help`), Qwen `<think>...</think>` stripping, UTF-8 safe chunking, sanitized `reqwest` error logging, and budgeted runtime skills via `skill_loader`. |
| **`skill_loader`** | Library (pure `std`) | Zero-external-dependency loader for `skills/registry.toml`. Enforces strict `dev` vs `runtime` separation (`dev` skills are never injected into bots), individual `enabled` toggles, agent/task filtering, strict `max_chars` context budgets, path-traversal rejection, and sanitization of hostile override directives. Provenance and verified MIT licenses/commits are tracked in [skills/PROVENANCE.md](skills/PROVENANCE.md). |
| **`rx-node/`** | Tower Inference Stack (Ubuntu 24.04 + ROCm 7.2) | Dedicated remote GPU node configuration (`config/systemd/*.example`, `qwen4-agent:stable` Modelfile, parameterized UFW LAN script), local CLI (`qwen-web`), MCP v2.3 server (`qwen-research-mcp`: runtime probe, 5 SSRF-hardened web research tools, 6 sandboxed dev tools, and 3 local skill/audit tools), plus bilingual anti-AI-slop skills (`outreach-email`, `cv-review`) verified in [rx-node/docs/SKILLS_EVALUATION.md](rx-node/docs/SKILLS_EVALUATION.md). |

---

## Roadmap (Not Yet Implemented)

The following evolutions are planned for this orchestrator and are **not** yet implemented in the current codebase:

- **End-to-End Live Benchmark on RX 7900 XT (`qwen4-agent:stable`, ROCm 7.1):** Recording comparative evaluation metrics against the existing local 8B baseline once live production traffic runs on the remote tower.
- **Additional Job Sources:** Expanding `job_agent` collectors with additional public Quebec/Canada job boards (without bypassing CAPTCHAs or anti-bot gates).
- **Email Receipt Tracking (IMAP/SMTP in Rust):** Monitoring a dedicated mailbox for application confirmation receipts and preparing optional outreach drafts, always gated by explicit human approval on Telegram.

---

## Reproducible Quick Start

### Prerequisites
- Windows 11 (or Windows 10) with [Rust toolchain](https://rustup.rs/) (Edition 2024)
- [Typst](https://github.com/typst/typst) CLI in `PATH` (or set `TYPST_BIN` in `.env`) for `job_agent` PDF compilation
- Local [Ollama](https://ollama.com/) instance or remote Ollama server reachable on your private network (or Gemini API key for `job_agent`)

### 1. Clone and configure environment
```powershell
git clone https://github.com/zafoli27-ui/rust-multi-agent-orchestrator.git
cd rust-multi-agent-orchestrator
Copy-Item .env.example .env
```

Edit `.env` (git-ignored, never committed) and set:
- `TELEGRAM_CHAT_ID` (numeric `i64`) and `TELEGRAM_USER_ID` (numeric `i64`, strongly recommended)
- `TELEGRAM_WATCH_TOKEN`, `TELEGRAM_JOB_TOKEN`, `TELEGRAM_CHAT_TOKEN`, `SPONTANEOUS_BOT_TOKEN`
- Optional for `job_agent` (ATS worker) and `spontaneous_mail_agent` (direct emails): `GMAIL_USER` (e.g. `prenom.nom@example.com`), `GMAIL_APP_PASSWORD`, `SMTP_HOST` (`smtp.gmail.com`), `SMTP_PORT` (`465`), `IMAP_HOST` (`imap.gmail.com`), `IMAP_PORT` (`993`), `SPONTANEOUS_DAILY_LIMIT` (`5`), `SPONTANEOUS_CV_PATH_FR` (e.g. `C:\Agents\spontaneous_mail_agent\cv\CV_FR.pdf`), `SPONTANEOUS_CV_PATH_EN` (e.g. `C:\Agents\spontaneous_mail_agent\cv\CV_EN.pdf`), `SPONTANEOUS_CV_PATH`, `SEARXNG_URL` (e.g. `http://192.168.1.50:8888`), `BRAVE_SEARCH_API_KEY`, `RX_ATS_WORKER_URL` (e.g. `http://192.168.1.50:8890`), `RX_WORKER_TOKEN`, `RX_NOVNC_URL` (e.g. `http://192.168.1.50:6080/vnc.html`)
- `OLLAMA_URL` (primary remote node, e.g. `http://192.168.1.50:11434`), `OLLAMA_MODEL` (`qwen4-agent:stable`), `OLLAMA_FALLBACK_URL` (`http://127.0.0.1:11434`), `OLLAMA_FALLBACK_MODEL` (`huihui_ai/qwen3-abliterated:8b`), `OLLAMA_NUM_CTX` (`16384`), and `OLLAMA_TIMEOUT_SECS` (`300`)

### 2. Configure private `job_agent` context from portable templates
```powershell
Copy-Item job_agent\contexte\profil.example.md job_agent\contexte\profil.md
Copy-Item job_agent\contexte\criteres.example.md job_agent\contexte\criteres.md
Copy-Item job_agent\contexte\instructions.example.md job_agent\contexte\instructions.md
Copy-Item job_agent\contexte\cv_master.example.json job_agent\contexte\cv_master.json
Copy-Item spontaneous_mail_agent\profile_highlights.example.json spontaneous_mail_agent\profile_highlights.json
```

Replace the placeholders in those git-ignored files with your own verified background and target criteria.

### 3. Build, verify, and test
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
```

### 4. Local OpSec check (without committing or pushing)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\push_github.ps1 -CheckOnly
```

### 5. Optional Windows startup & least-privilege hardening
- Standard startup registration (Administrator PowerShell): `.\scripts\fix_watchdog_autostart.ps1`
- Optional migration off `SYSTEM` to a dedicated low-privilege account (review before running): `.\scripts\harden_watchdog_task.ps1`

---

## Empirical Baseline & Verification

An empirical comparative evaluation of the `skills/` layer (without vs. with skills on 3 fictional test cases) was executed on `2026-12-09` (recorded at commit `82bdb66` in [docs/EVALUATION_SKILLS.md](docs/EVALUATION_SKILLS.md)):

- **Model & quantization:** `huihui_ai/qwen3-abliterated:8b` (`Q4_K_M`, 8.2B parameters) via local Ollama on RTX 2070 (8 GB VRAM)
- **Inference settings:** `num_ctx = 8192`, `temperature = 0.2`, `seed = 42`
- **Key findings:**
  - Offer extraction (`offer_extraction`): `fact-checking` eliminated unsourced offer keywords (`Splunk`, `CISSP`) and unstated skill-level extrapolation while preserving valid JSON and ignoring neutralized prompt-injection payloads.
  - Changelog drafting (`changelog_writing`): output became 12.5% shorter (`512 -> 448` chars) and corrected a terminology error (`two-factor` -> `two-step confirmation`) with zero invented metrics.
  - Cover letter drafting (`cover_letter`): exposed a real 8B-model failure mode under longer system prompts (drift to third person and extrapolating `"aims to obtain CISSP or Security+"`). This finding directly motivated the deterministic `cv_validator` module in `job_agent` so factual integrity never depends solely on LLM prompts.

---

## Known Limitations

No software control provides absolute security. Current limitations of this workspace include:

1. **Windows host privilege level:** The default `WatchdogBotAutostart` scheduled task runs under `SYSTEM` until the operator explicitly reviews and executes `scripts/harden_watchdog_task.ps1` with a dedicated low-privilege service account.
2. **External job board fragility:** Public HTML collectors (Job Bank QC, Jobillico QC) depend on upstream page markup and can break silently when target sites change structure; no CAPTCHA or anti-bot mechanism is bypassed.
3. **Small-model reliability:** Running an 8B quantized model locally works for fallback and structured triage, but still exhibits occasional style or factual drift on free-form prose; deterministic Rust validators (`cv_validator`, `cv_master.json`, `validate_pdf_file`) are required as hard gates.
4. **PDF text inspection scope:** The built-in pure-Rust PDF inspector supports uncompressed PDFs and FlateDecode + `ToUnicode` CMap streams produced by Typst; encrypted PDFs or exotic font encodings outside Typst templates are not targeted.
5. **Supply-chain auditing:** `cargo-audit` is not yet installed locally or wired into `.github/workflows/ci.yml`; adding RustSec advisory checks in CI is recommended.
6. **External submission:** `job_agent` intentionally stops at `brouillon` (draft) status and sends generated PDFs to Telegram for human review; automated portal submission is not implemented.
