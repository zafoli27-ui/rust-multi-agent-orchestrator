# Qwen4 Local AI Infrastructure (`qwen-web` + `qwen-research-mcp`)

Local, privacy-first AI inference, autonomous internet research, runtime self-awareness, anti-AI-slop specialized skills (`outreach-email`, `cv-review`), and sandboxed code verification built around **Ollama + ROCm 7.2** on Ubuntu 24.04 LTS with an **AMD Radeon RX 7900 XT (20 GiB VRAM)**.

Designed to run standalone on the GPU tower **and** serve as the dedicated inference + skills backend for the LAN-connected Rust multi-agent orchestrator workstation (see [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md)).

---

## 1. Model Specification

| Property | Verified Value |
| --- | --- |
| **Primary Model Tags** | `qwen4-abliterated:iq4xs` (`ad3a64b2cfa0`) & alias `qwen4-agent:stable` (`75128c882fc7`, shared GGUF layer, `num_ctx=32768`) |
| **Source Weights** | `Qwen4-35B-A3B-Abliterated-IQ4_XS` (GGUF) |
| **Architecture / Family** | `qwen4exp` (Mixture-of-Experts, `56.4B` total parameters) |
| **Quantization & Footprint** | `IQ4_XS` (`32 GB` on disk / `~28.14 GiB` loaded in memory) |
| **Context Window** | Native `1,048,576`; active runtime **`32,768`** (`qwen4-agent:stable` & `qwen-web` default) |
| **Renderer / Parser** | `qwen4` / `qwen4` (`renderer_parser`) |
| **Native Capabilities** | `completion`, `tools`, `thinking` (`false`, `off`, `low`, `high`, `xhigh`; `qwen-web` default: **`low`**) |
| **Sampling Defaults** | `temperature = 0.6`, `top_p = 0.95`, `repeat_penalty = 1.0` |
| **Live Memory Offload** | `~17.38 GiB` VRAM / `~28.14 GiB` total (**`~62% GPU / ~38% CPU`**) via `llamacpp` runner |
| **Sustained Throughput** | **~66–73.5 tok/s** generation; **~200+ tok/s** prompt eval |

> Model weights and quantization are left untouched. All runtime tuning (`num_ctx=32768`, `think="low"`, verified system prompts, loop guards) is applied cleanly via `qwen-web` or the zero-copy `qwen4-agent:stable` alias.

---

## 2. Host Hardware, OS & Local Toolchains

| Component | Verified Specification |
| --- | --- |
| **Operating System** | Ubuntu `24.04.5 LTS` (Noble Numbat), kernel `7.0.0-44-generic` (`x86_64`) |
| **CPU** | AMD Ryzen 5 7600X (6 cores / 12 threads) |
| **Primary GPU** | AMD Radeon RX 7900 XT (Navi 31, `20 GiB` VRAM, `amdgpu` driver; iGPU disabled via `OLLAMA_IGPU_ENABLE=0`) |
| **GPU Compute Stack** | Native **ROCm 7.2** bundled with Ollama (`libamdhip64.so.7.2.70201`, Vulkan disabled) |
| **Memory & Swap** | 32 GB DDR5 RAM (`30.49 GiB` usable), 1 TB NVMe SSD, `32 GiB` swap (`vm.swappiness=10`) |
| **Ollama** | `0.40.22` (`llama-server` backend, `OLLAMA_NO_CLOUD=1`, UFW-restricted LAN access on TCP `11434`) |
| **Python** | `3.12.3` in isolated `.venv` (`mcp 2.3`, `httpx`, `ddgs`/`primp`, `trafilatura`, `beautifulsoup4`, `html2text`, `rich`, `prompt-toolkit`, `pytest`) |
| **Rust (user-space)** | `rustc 1.100.1`, `cargo 1.100.1`, `clippy 0.1.100`, `rustfmt 1.11.0-stable` (`~/.cargo/bin`) |
| **C Linker / TLS Note** | `build-essential` (`gcc`/`g++`/`make`) installed; `pkg-config`/`libssl-dev` absent → Rust crates use pure-Rust TLS (`rustls` / `ureq`) |

---

## 3. Ollama Systemd Configuration & LAN Access

Sanitized configuration templates live under `config/systemd/` and `config/modelfiles/`:

- [config/systemd/override.conf.example](config/systemd/override.conf.example): Flash Attention (`1`), `q8_0` KV cache, single loaded model & parallel slot (`1`), `32768` context, `30m` keep-alive, `OLLAMA_IGPU_ENABLE=0`, `OLLAMA_VULKAN=false`, `OLLAMA_NO_CLOUD=1`, `OLLAMA_HOST=0.0.0.0:11434`.
- [config/systemd/desktop.conf.example](config/systemd/desktop.conf.example): `LLAMA_ARG_FIT_TARGET=2048` (`2 GiB` VRAM margin to prevent desktop freezes).
- [config/modelfiles/qwen4-agent-stable.Modelfile](config/modelfiles/qwen4-agent-stable.Modelfile): Creates the `qwen4-agent:stable` alias with `num_ctx 32768` sharing the existing GGUF layer.

### Restricting LAN Access to a Single Trusted Workstation (UFW)

Use the parameterized setup script (no IPs hardcoded in Git):

```bash
sudo ./scripts/enable_ollama_lan_rog.sh --client-ip <TRUSTED_CLIENT_IPV4>
```

From the trusted workstation (e.g. a Rust multi-agent orchestrator), point your Ollama client to `http://<TOWER_LAN_IP>:11434` using model `qwen4-agent:stable`. See [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) for the full hybrid integration contract.

### Local SearXNG JSON Search Stack (`searxng/` — Port `8888`)

A private SearXNG JSON search stack lives under `rx-node/searxng/` to feed autonomous dork discovery (public LinkedIn posts & Quebec SMEs/MSSPs) to `qwen-web` and LAN agents (`spontaneous_mail_agent`):

- [searxng/docker-compose.yml](searxng/docker-compose.yml): Hardened container exposing `0.0.0.0:8888` -> `8080`, mounting local `settings.yml` read-only.
- [searxng/settings.yml.example](searxng/settings.yml.example): Enables `formats: [html, json]`, disables public rate limiting (`limiter: false`), uses `safe_search: 1`, enables verified engines (`yahoo`, `google cse`, `brave`, `bing`), and disables blocked engines (`google`, `duckduckgo`, `qwant`).
- [searxng/setup_local.sh](searxng/setup_local.sh): Generates gitignored `settings.yml` + `.env` with a local random 256-bit `secret_key` (`chmod 600`) and launches Docker Compose (or prints user-space Python fallback instructions if Docker is absent).
- [searxng/enable_ufw_lan.sh](searxng/enable_ufw_lan.sh): Restricts TCP `8888` via UFW strictly to RFC1918 private LAN ranges (`sudo ./searxng/enable_ufw_lan.sh --client-ip 192.168.1.50` or `--subnet <PRIVATE_LAN_CIDR>`).

Quick health verification for both Ollama (`11434`) and SearXNG (`8888`):

```bash
.venv/bin/python scripts/health_check.py --probe-16k
```

### Non-Blocking Multi-Tab ATS Worker (`ats_worker/` — Ports `8890` / `6080`)

A non-blocking Playwright + Xvfb/noVNC worker under `rx-node/ats_worker/` processes `portal_only` / ATS application queues sent over LAN while keeping human approval mandatory before submission:

- **Isolated visible Chromium in `Xvfb :99`** (`x11vnc` bound strictly to loopback `127.0.0.1:5900` — note `x11vnc 0.9.16` `libvncserver` also opens `[::1]:5900` loopback even with `-noipv6 -no6` — bridged via `websockify`/noVNC on `6080/tcp`) using a dedicated profile directory (`chromium-profile/`, zero personal LinkedIn/Gmail sessions).
- **Authenticated HTTP API (`0.0.0.0:8890`, `RX_WORKER_TOKEN`)**:
  - `POST /jobs/enqueue` (`{job_id, company, role, careers_url, lang, candidate_email, profile_data, cv_filename, cv_base64}` or `cv_path`)
  - `GET /jobs/status` (`queued`, `filling`, `needs_human_captcha`, `needs_otp`, `awaiting_submit_approval`, `submitted`, `failed`, `cancelled`; includes `warnings`, `otp_requested_at`, and `otp_domain_hint`)
  - `GET /jobs/{job_id}/screenshot` (PNG review / CAPTCHA / OTP screenshot)
  - `POST /jobs/{job_id}/resume` (verifies CAPTCHA is gone on the existing open tab and resumes filling)
  - `POST /jobs/{job_id}/otp` (`{"code": "123456"}` — strict 4–8 digit validation, never logged in plaintext; injects OTP into the active open tab and resumes filling)
  - `POST /jobs/{job_id}/submit` (clicks final submit **only** from `awaiting_submit_approval` and captures confirmation PNG)
  - `POST /jobs/{job_id}/cancel` (closes tab and removes staged temporary PDF)
- **Non-blocking CAPTCHA & OTP handling**:
  - Detects `turnstile`, `recaptcha`, `hcaptcha`, `arkose`, WAF/human-verification gates, and login/SSO walls. Leaves the tab **open** in `Xvfb`, sets `needs_human_captcha`, sends `"Wake up, we need help!"` with company/URL/noVNC link (`http://192.168.1.50:6080/vnc.html`), and immediately opens a new tab for the next queued job.
  - Detects email verification / OTP screens (Workday, Taleo, iCIMS, `autocomplete="one-time-code"`, single-digit multi-box inputs). Leaves the tab **open**, sets `needs_otp` with `otp_requested_at` and `otp_domain_hint`, frees the worker for parallel jobs, and resumes the exact same tab when `POST /jobs/{job_id}/otp` delivers the code.
- **Concurrency & DOM safety guards**: Serializes persistent `chromium-profile` launch with a double-checked `asyncio.Lock`, validates `is_visible()`/`is_enabled()` (3 s timeout) before each action (recording skipped selectors in `warnings`), and rejects generic search portals with `"Page portail générique sans formulaire de candidature direct"`.
- **Prompt-injection & profile invariants**: Wraps all DOM/page text inside `<untrusted_external_data>`, maps fields via `qwen4-agent:stable` (`127.0.0.1:11434`), always fills email fields with `candidate_email` (e.g. `candidat@example.com`), and attaches the staged FR/EN PDF CV.

Setup and RFC1918 LAN firewall restriction:

```bash
./ats_worker/setup_local.sh
sudo apt-get update && sudo apt-get install -y xvfb x11vnc novnc websockify openbox
sudo ./ats_worker/enable_ufw_novnc.sh --client-ip 192.168.1.50
systemctl --user enable --now rx-ats-worker.service
```

---

## 4. Specialized Skills (Anti-AI Slop)

Canonical skill definitions live in `skills/` (plain `SKILL.md` + `rubric.json`, reusable by both `qwen-web` and external Rust/Python orchestrators):

- **[`skills/outreach-email/`](skills/outreach-email/SKILL.md)** (`v1.1.0`) — Short, direct, human-toned cold outreach and spontaneous applications (FR & EN). Enforces candidate-first opening (never opens with company description/flattery), LinkedIn post personalization (`recruiter_name` + natural post reference), CV already attached (strictly forbids *"I can send my résumé"* / *"je peux vous envoyer mon CV"*), email-reply closing, zero phone numbers in body or signature, geographic anchor (**Montréal / Québec / Canada remote**), `85–175` words, zero AI clichés, at most 1 em-dash, zero exclamation marks, and mandatory `audit_ai_slop` verification.
- **[`skills/cv-review/`](skills/cv-review/SKILL.md)** — Dual-axis CV critique (FR & EN) combining human hiring-manager readability and ATS alignment for SOC / Blue Team, Incident Response, Active Directory / IAM, and IT Automation roles. Flags AI slop, vague duties, exaggerated claims, date overlaps, and keyword stuffing; never invents experience or metrics (uses `[à confirmer]` placeholders).

See [docs/SKILLS_EVALUATION.md](docs/SKILLS_EVALUATION.md) for real anonymized A/B benchmark outputs on `qwen4-agent:stable`.

---

## 5. Complete MCP Tool Reference (15 Tools)

`qwen-research-mcp` exposes 15 tools over MCP v2.3 (`stdio` or localhost-only `streamable-http`):

### Local Runtime & Skills (4 Tools — Always Active, Online & Offline)

| Tool | Purpose |
| --- | --- |
| `get_runtime_environment` | Read-only live verification of Ollama version, loaded model/offload, allowlisted drop-ins, OS/kernel, CPU, RX 7900 XT VRAM, ROCm, RAM/swap, local compilers, and privacy boundaries (zero usernames/paths/secrets). |
| `list_skills` | Lists installed local skills (`outreach-email`, `cv-review`). |
| `get_skill_instructions` | Loads canonical `SKILL.md` rules and `rubric.json` for a skill. |
| `audit_ai_slop` | Deterministic bilingual (FR/EN) audit of clichés, vague CV phrases, word count, sentence-length cadence, em-dashes, exclamations, and ATS keyword coverage / stuffing alerts. |

### External Internet Research (5 Tools — Disabled with `--no-web` / `/noweb`)

| Tool | Implementation |
| --- | --- |
| `web_search` | Free multi-engine search via `ddgs` (`primp`) + optional localhost `SEARXNG_URL`, official-domain ranking, short-query retry. |
| `fetch_webpage` | Direct local `httpx` GET (HTTP/2, 2 MiB cap, SSRF & redirect-IP guard) + hidden-HTML stripping + Markdown docs extraction (`focus_query`). |
| `github_search` | Direct `api.github.com` (`repos`, `issues`, `releases`, `readme`, `file`; optional `GITHUB_TOKEN`). |
| `security_lookup` | Direct NVD 2.0 CVE API, OSV.dev package advisories, and locally cached CISA KEV JSON. |
| `verify_package` | Direct official registry checks (`pypi`, `crates`, `npm`, `go`, `github`). |

### Sandboxed Development Tools (6 Tools — Disabled with `--no-dev` / `/nodev`)

Confined strictly inside the dedicated sandbox workspace (`QWEN_DEV_WORKSPACE`, default `$HOME/.gemini/antigravity/scratch/qwen-dev-workspace`):

| Tool | Purpose |
| --- | --- |
| `read_file` / `write_file` / `list_directory` | Path- and symlink-confined UTF-8 file operations (512 KiB cap, blocks `..`, `~`, `.git/hooks`). |
| `compile_code` | Auto-detects Rust (`cargo check`/`build`/`clippy`), Python, Go, or C/C++; returns `PASSED`/`FAILED` + real diagnostics. |
| `run_tests` | Runs `cargo test`, `pytest`, or `go test` with verified `PASSED`/`FAILED` output. |
| `restricted_terminal` | Allowlisted non-root dev commands (`shell=False`, blocks metacharacters `; & \| \` $ < >`, blocks `sudo`/`bash`/`sh`/`curl`/`wget`/`ssh`/`git push`, strips env secrets). |

---

## 6. Usage Guide

### Installation (User-Space)

```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip setuptools wheel
.venv/bin/pip install -e .
mkdir -p "$HOME/.local/bin"
ln -sf "$PWD/.venv/bin/qwen-web" "$HOME/.local/bin/qwen-web"
ln -sf "$PWD/.venv/bin/qwen-research-mcp" "$HOME/.local/bin/qwen-research-mcp"
```

### Interactive `qwen-web` Session

```bash
qwen-web
# Or launch directly with a skill and model alias:
qwen-web --model qwen4-agent:stable --skill outreach-email
qwen-web --model qwen4-agent:stable --no-web --skill cv-review
```

Slash commands: `/web`, `/noweb`, `/dev`, `/nodev`, `/skill <name|off>`, `/skills`, `/workspace`, `/think <off|low|high|xhigh>`, `/thinking`, `/env`, `/tools`, `/sources`, `/stats`, `/reset`, `/help`, `/quit`.

### One-Shot CLI Examples

```bash
# Draft a zero-AI-slop outreach email offline
qwen-web --model qwen4-agent:stable --no-web --skill outreach-email \
  "Rédige une candidature spontanée FR pour une équipe SOC (profil junior AD/Sysmon/Python)..."

# Review a CV completely offline (zero PII leaves the host)
qwen-web --model qwen4-agent:stable --no-web --skill cv-review < anonymized_cv.txt

# Autonomous technical research with citations
qwen-web --verbose "Check the latest stable version of tokio on crates.io and explain tokio::select! cancellation safety"
```

### Connecting `qwen-research-mcp` to External MCP Clients

```json
{
  "mcpServers": {
    "qwen-research": {
      "command": "qwen-research-mcp",
      "args": ["--transport", "stdio"]
    }
  }
}
```

Optional environment variables: `OLLAMA_HOST`, `QWEN_DEV_WORKSPACE`, `GITHUB_TOKEN`, `SEARXNG_URL` (localhost only).

---

## 7. Security, OpSec & Verification

### Automated Test & OpSec Audit Suite

```bash
# Full security, sandbox, skills & live MCP round-trip suite
.venv/bin/pytest -v tests/test_security.py tests/test_dev_sandbox.py tests/test_skills.py

# Pre-push OpSec scanner (checks Git-tracked files for LAN IPs, usernames, secrets, non-example emails)
python3 scripts/opsec_audit.py
```

- **Pytest suite**: **68/68 passed** (SSRF/redirect blocking, outbound secret/path redaction, HTML & prompt-injection sanitization, transactional history rollback, sandbox confinement, 17 `restricted_terminal` blocks, bilingual anti-AI-slop linter + `outreach-email` v1.1.0 policy checks, non-blocking ATS worker CAPTCHA pause/resume, `asyncio.Lock` concurrency guard, hidden-field `warnings`, generic portal rejection, 6-digit OTP relay `needs_otp` → `/otp`, approval gates, and live MCP stdio execution of all 15 tools).
- **Autonomous Rust build test (`qwen-console`)**: `qwen4-abliterated:iq4xs` researched `ureq 3.6` on `docs.rs` and Ollama's `docs/api.md`, wrote 6 Rust modules, fixed compiler and API errors autonomously, passed **24/24 unit tests with 0 warnings**, and ran live against local Ollama at `71.03 tok/s`.
- **Specialized skills A/B evaluation**: Verified on `qwen4-agent:stable` at `~68–69 tok/s` (see [docs/SKILLS_EVALUATION.md](docs/SKILLS_EVALUATION.md)).
- **With-vs-without internet benchmarks**: Verified accurate live PyPI (`mcp 2.3.0`), `crates.io` (`reqwest 0.13.5`, 5.5× less thinking than offline), CISA KEV, Ollama releases, and false-premise correction with steady `~19.0–19.3 GiB / 20 GiB` VRAM and zero desktop freezes.

---

## 8. Repository Layout

```text
.
├── .gitignore
├── pyproject.toml
├── README.md
├── ats_worker/
│   ├── .gitignore                # Ignores .env, chromium-profile/, artifacts/, PDFs, PNGs
│   ├── .env.example              # Token & LAN config template (no real IPs/secrets)
│   ├── __init__.py
│   ├── browser.py                # Visible persistent Playwright Chromium backend
│   ├── captcha.py                # Read-only CAPTCHA/anti-bot/human-gate detector
│   ├── enable_ufw_novnc.sh       # RFC1918 LAN-only UFW rule for 6080/tcp & 8890/tcp
│   ├── llm_mapper.py             # <untrusted_external_data> Ollama mapper + invariants
│   ├── setup_local.sh            # Generates .env (0600) & rx-ats-worker.service
│   ├── start_stack.sh            # Starts Xvfb :99, localhost x11vnc, noVNC & uvicorn
│   └── worker.py                 # Non-blocking async multi-tab queue & Starlette API
├── config/
│   ├── modelfiles/qwen4-agent-stable.Modelfile
│   └── systemd/{override.conf.example,desktop.conf.example}
├── docs/
│   └── SKILLS_EVALUATION.md      # Anonymized A/B evaluation of outreach-email & cv-review
├── scripts/
│   ├── enable_ollama_lan_rog.sh  # Parameterized systemd + UFW LAN setup (--client-ip)
│   ├── health_check.py           # Combined Ollama (:11434 + 16k probe) & SearXNG (:8888) check
│   └── opsec_audit.py            # Automated pre-push OpSec leak scanner
├── searxng/
│   ├── .gitignore                # Ignores local settings.yml, .env, .venv/, searxng-src/
│   ├── docker-compose.yml        # SearXNG container stack (0.0.0.0:8888 -> 8080)
│   ├── enable_ufw_lan.sh         # RFC1918 LAN-only UFW rule for TCP 8888
│   ├── settings.yml.example      # Pre-tuned JSON/HTML SearXNG template
│   └── setup_local.sh            # Local random secret_key generator & stack launcher
├── skills/
│   ├── outreach-email/{SKILL.md,rubric.json}
│   └── cv-review/{SKILL.md,rubric.json}
├── src/qwen_web_research/
│   ├── {__init__,agent,cli,dev_tools,mcp_server,prompts,research,runtime_env,security,skills}.py
└── tests/
    ├── test_security.py          # Security, SSRF, privacy, history rollback, live 15-tool MCP test
    ├── test_dev_sandbox.py       # Sandbox confinement, terminal exploit blocks, Rust MCP loop
    ├── test_skills.py            # Skills discovery, FR/EN AI-slop linter, ATS checks, MCP tools
    ├── test_ats_worker.py        # Non-blocking CAPTCHA/OTP relay, lock, warnings & auth tests
    ├── test_awareness.py         # Live runtime awareness & multi-turn verification runner
    ├── run_benchmarks.py         # With-vs-without internet access benchmark runner
    ├── run_rust_app_eval.py      # Autonomous Rust build evaluation harness
    └── run_skills_eval.py        # Live A/B skills evaluation harness
```
