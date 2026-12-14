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

---

## 4. Specialized Skills (Anti-AI Slop)

Canonical skill definitions live in `skills/` (plain `SKILL.md` + `rubric.json`, reusable by both `qwen-web` and external Rust/Python orchestrators):

- **[`skills/outreach-email/`](skills/outreach-email/SKILL.md)** — Short, direct, human-toned cold outreach and spontaneous applications (FR & EN) tailored to MSSPs/SOCs, public/municipal orgs, tech/SaaS teams, R&D labs, or HR. Enforces `80–160` words, zero AI clichés, at most 1 em-dash, zero exclamation marks, mandatory `audit_ai_slop` verification, a self-evaluation table, and explicit `[...]` personalization items.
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

- **Pytest suite**: **57/57 passed** (SSRF/redirect blocking, outbound secret/path redaction, HTML & prompt-injection sanitization, transactional history rollback, sandbox confinement, 17 `restricted_terminal` blocks, bilingual anti-AI-slop linter, and live MCP stdio execution of all 15 tools).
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
├── config/
│   ├── modelfiles/qwen4-agent-stable.Modelfile
│   └── systemd/{override.conf.example,desktop.conf.example}
├── docs/
│   └── SKILLS_EVALUATION.md      # Anonymized A/B evaluation of outreach-email & cv-review
├── scripts/
│   ├── enable_ollama_lan_rog.sh  # Parameterized systemd + UFW LAN setup (--client-ip)
│   └── opsec_audit.py            # Automated pre-push OpSec leak scanner
├── skills/
│   ├── outreach-email/{SKILL.md,rubric.json}
│   └── cv-review/{SKILL.md,rubric.json}
├── src/qwen_web_research/
│   ├── {__init__,agent,cli,dev_tools,mcp_server,prompts,research,runtime_env,security,skills}.py
└── tests/
    ├── test_security.py          # Security, SSRF, privacy, history rollback, live 15-tool MCP test
    ├── test_dev_sandbox.py       # Sandbox confinement, terminal exploit blocks, Rust MCP loop
    ├── test_skills.py            # Skills discovery, FR/EN AI-slop linter, ATS checks, MCP tools
    ├── test_awareness.py         # Live runtime awareness & multi-turn verification runner
    ├── run_benchmarks.py         # With-vs-without internet access benchmark runner
    ├── run_rust_app_eval.py      # Autonomous Rust build evaluation harness
    └── run_skills_eval.py        # Live A/B skills evaluation harness
```
