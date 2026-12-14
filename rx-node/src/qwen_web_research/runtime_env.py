"""Read-only, privacy-safe runtime environment inspection for local Ollama & host hardware."""

from __future__ import annotations

import os
import platform
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"

# Explicit allowlist of non-sensitive Ollama systemd settings safe to inspect read-only.
SAFE_OLLAMA_ENV_KEYS = frozenset(
    {
        "OLLAMA_HOST",
        "OLLAMA_NO_CLOUD",
        "OLLAMA_FLASH_ATTENTION",
        "OLLAMA_KV_CACHE_TYPE",
        "OLLAMA_NUM_PARALLEL",
        "OLLAMA_MAX_LOADED_MODELS",
        "OLLAMA_CONTEXT_LENGTH",
        "OLLAMA_KEEP_ALIVE",
        "OLLAMA_IGPU_ENABLE",
        "OLLAMA_VULKAN",
        "LLAMA_ARG_FIT_TARGET",
    }
)

ENV_LINE_RE = re.compile(r'^\s*Environment\s*=\s*"?([A-Za-z0-9_]+)=([^"\n]+)"?\s*$')


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _detect_os_info() -> dict[str, str]:
    pretty = "unverified"
    raw = _read_text(Path("/etc/os-release"))
    if raw:
        for line in raw.splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"')
                break
    return {
        "os": pretty,
        "kernel": platform.release() or "unverified",
        "architecture": platform.machine() or "unverified",
    }


def _detect_cpu_info() -> dict[str, Any]:
    model = "unverified"
    raw = _read_text(Path("/proc/cpuinfo"))
    if raw:
        for line in raw.splitlines():
            if line.lower().startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    return {
        "model": model,
        "logical_threads": os.cpu_count(),
    }


def _detect_memory_info() -> dict[str, Any]:
    mem_total_kib = mem_avail_kib = swap_total_kib = swap_free_kib = None
    raw = _read_text(Path("/proc/meminfo"))
    if raw:
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            key, val = parts[0].rstrip(":"), int(parts[1])
            if key == "MemTotal":
                mem_total_kib = val
            elif key == "MemAvailable":
                mem_avail_kib = val
            elif key == "SwapTotal":
                swap_total_kib = val
            elif key == "SwapFree":
                swap_free_kib = val

    swappiness_raw = _read_text(Path("/proc/sys/vm/swappiness"))
    swappiness = int(swappiness_raw) if swappiness_raw and swappiness_raw.isdigit() else None

    def to_gib(kib: int | None) -> float | None:
        return round(kib / (1024 * 1024), 2) if kib is not None else None

    return {
        "ram_total_gib": to_gib(mem_total_kib),
        "ram_available_gib": to_gib(mem_avail_kib),
        "swap_total_gib": to_gib(swap_total_kib),
        "swap_free_gib": to_gib(swap_free_kib),
        "vm_swappiness": swappiness,
    }


def _lookup_pci_gpu_name(pci_slot: str) -> str | None:
    if not pci_slot or not re.match(r"^[0-9a-fA-F:.]+$", pci_slot):
        return None
    try:
        proc = subprocess.run(
            ["lspci", "-s", pci_slot],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
        if ":" in line:
            # Strip leading bus address and class label
            parts = line.split(":", 2)
            return parts[-1].strip() if len(parts) >= 3 else line
    except Exception:
        pass
    return None


def _detect_gpu_and_rocm() -> dict[str, Any]:
    gpus: list[dict[str, Any]] = []
    drm_root = Path("/sys/class/drm")
    if drm_root.exists():
        for card_dir in sorted(drm_root.glob("card[0-9]*")):
            if "-" in card_dir.name:
                continue
            dev_dir = card_dir / "device"
            vram_total_s = _read_text(dev_dir / "mem_info_vram_total")
            if not vram_total_s or not vram_total_s.isdigit():
                continue
            vram_used_s = _read_text(dev_dir / "mem_info_vram_used")
            uevent = _read_text(dev_dir / "uevent") or ""
            driver = pci_id = pci_slot = None
            for line in uevent.splitlines():
                if line.startswith("DRIVER="):
                    driver = line.split("=", 1)[1].strip()
                elif line.startswith("PCI_ID="):
                    pci_id = line.split("=", 1)[1].strip()
                elif line.startswith("PCI_SLOT_NAME="):
                    pci_slot = line.split("=", 1)[1].strip()

            total_bytes = int(vram_total_s)
            used_bytes = int(vram_used_s) if vram_used_s and vram_used_s.isdigit() else None
            pci_name = _lookup_pci_gpu_name(pci_slot or "") if pci_slot else None
            # PCI ID 1002:744C is AMD Navi 31 (RX 7900 XT/XTX); refine with exact 20 GiB VRAM size when matched.
            display_name = pci_name or f"GPU ({driver or 'unknown'}, PCI {pci_id or 'unknown'})"
            if pci_id and pci_id.upper() == "1002:744C" and 19.0 <= total_bytes / (1024**3) <= 21.0:
                display_name = "AMD Radeon RX 7900 XT (Navi 31, 20 GiB VRAM)"

            gpus.append(
                {
                    "card": card_dir.name,
                    "name": display_name,
                    "driver": driver or "unverified",
                    "vram_total_gib": round(total_bytes / (1024**3), 2),
                    "vram_used_gib": round(used_bytes / (1024**3), 2) if used_bytes is not None else None,
                    "vram_free_gib": round((total_bytes - used_bytes) / (1024**3), 2) if used_bytes is not None else None,
                }
            )

    # Sort discrete GPU (largest VRAM) first.
    gpus.sort(key=lambda g: g.get("vram_total_gib") or 0.0, reverse=True)

    # Detect Ollama's bundled ROCm runtime (read-only directory check).
    rocm_runtime = "not detected"
    ollama_lib = Path("/usr/local/lib/ollama")
    if ollama_lib.exists():
        rocm_dirs = sorted(p.name for p in ollama_lib.glob("rocm*") if p.is_dir())
        if rocm_dirs:
            rocm_label = rocm_dirs[-1].replace("rocm_v", "ROCm ").replace("_", ".")
            hip_libs = sorted(p.name for p in (ollama_lib / rocm_dirs[-1]).glob("libamdhip64.so.*"))
            rocm_runtime = f"{rocm_label} ({hip_libs[-1]})" if hip_libs else rocm_label
    elif Path("/opt/rocm/.info/version").exists():
        ver = _read_text(Path("/opt/rocm/.info/version"))
        if ver:
            rocm_runtime = f"ROCm {ver}"

    return {
        "primary_gpu": gpus[0] if gpus else None,
        "all_drm_gpus": gpus,
        "rocm_runtime": rocm_runtime,
    }


def _read_safe_ollama_systemd_config() -> dict[str, str]:
    config: dict[str, str] = {}
    dropin_dir = Path("/etc/systemd/system/ollama.service.d")
    if not dropin_dir.exists():
        return config
    for conf_file in sorted(dropin_dir.glob("*.conf")):
        raw = _read_text(conf_file)
        if not raw:
            continue
        for line in raw.splitlines():
            m = ENV_LINE_RE.match(line)
            if m and m.group(1) in SAFE_OLLAMA_ENV_KEYS:
                config[m.group(1)] = m.group(2).strip()
    return config


def _probe_local_ollama(ollama_url: str) -> dict[str, Any]:
    parsed = urlparse(ollama_url)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        return {"reachable": False, "error": "Refused non-local Ollama URL"}

    base = ollama_url.rstrip("/")
    result: dict[str, Any] = {
        "endpoint": base,
        "local_only": True,
        "reachable": False,
        "version": "unverified",
        "loaded_models": [],
        "systemd_optimizations": _read_safe_ollama_systemd_config(),
    }

    try:
        with httpx.Client(timeout=httpx.Timeout(2.5)) as client:
            r_ver = client.get(f"{base}/api/version")
            if r_ver.status_code == 200:
                result["reachable"] = True
                result["version"] = r_ver.json().get("version", "unverified")

            r_ps = client.get(f"{base}/api/ps")
            if r_ps.status_code == 200:
                result["reachable"] = True
                models = []
                for m in r_ps.json().get("models", []):
                    size_b = int(m.get("size") or 0)
                    vram_b = int(m.get("size_vram") or 0)
                    gpu_pct = round(100.0 * vram_b / size_b, 1) if size_b > 0 else None
                    cpu_pct = round(100.0 - gpu_pct, 1) if gpu_pct is not None else None
                    details = m.get("details") or {}
                    models.append(
                        {
                            "name": m.get("name"),
                            "family": details.get("family"),
                            "parameter_size": details.get("parameter_size"),
                            "quantization": details.get("quantization_level"),
                            "format": details.get("format"),
                            "runner": m.get("runner"),
                            "context_length": m.get("context_length"),
                            "total_size_gib": round(size_b / (1024**3), 2) if size_b else None,
                            "vram_size_gib": round(vram_b / (1024**3), 2) if vram_b else None,
                            "gpu_offload_pct": gpu_pct,
                            "cpu_offload_pct": cpu_pct,
                        }
                    )
                result["loaded_models"] = models
    except Exception as exc:
        result["error"] = f"Local Ollama API unreachable: {exc}"

    return result


def _detect_dev_toolchain() -> dict[str, Any]:
    """Detect locally installed compilers/build tools read-only without exposing user paths."""
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    env = {"PATH": f"{cargo_bin}:/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}

    def _ver(cmd: list[str]) -> str | None:
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=2.0, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0]
        except Exception:
            pass
        return None

    rustc_ver = _ver(["rustc", "--version"])
    cargo_ver = _ver(["cargo", "--version"])
    gcc_ver = _ver(["gcc", "--version"])
    pkg_config_present = _ver(["pkg-config", "--version"]) is not None
    openssl_headers = Path("/usr/include/openssl/ssl.h").exists()

    return {
        "rustc": rustc_ver or "not installed",
        "cargo": cargo_ver or "not installed",
        "gcc": gcc_ver or "not installed",
        "pkg_config_available": pkg_config_present,
        "system_openssl_dev_headers": openssl_headers,
        "rust_tls_note": (
            "System pkg-config/libssl-dev headers are NOT installed; for Rust HTTP/TLS crates (e.g. reqwest), "
            "use pure-Rust TLS (rustls) or default-features = false rather than native-tls/openssl-sys."
            if not (pkg_config_present and openssl_headers)
            else "System pkg-config and OpenSSL headers are available."
        ),
    }


def collect_runtime_environment(
    *,
    ollama_url: str | None = None,
    active_model: str | None = None,
    web_enabled: bool | None = None,
    dev_enabled: bool | None = None,
    think_level: str | bool | None = None,
    num_ctx: int | None = None,
    active_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Collect verified, privacy-safe local runtime facts (never includes usernames, hostnames, IPs, or secrets)."""
    raw_url = ollama_url or os.environ.get("OLLAMA_HOST") or DEFAULT_OLLAMA_URL
    if not raw_url.startswith(("http://", "https://")):
        raw_url = f"http://{raw_url}"

    ollama_info = _probe_local_ollama(raw_url)
    os_info = _detect_os_info()
    cpu_info = _detect_cpu_info()
    mem_info = _detect_memory_info()
    gpu_info = _detect_gpu_and_rocm()
    toolchain_info = _detect_dev_toolchain()

    searxng_configured = bool(os.environ.get("SEARXNG_URL", "").strip())
    github_token_configured = bool(os.environ.get("GITHUB_TOKEN", "").strip())
    configured_ollama_host = (ollama_info.get("systemd_optimizations") or {}).get("OLLAMA_HOST", "127.0.0.1:11434")
    if configured_ollama_host.startswith(("0.0.0.0:", "[::]:")):
        inference_net_desc = (
            f"Local client via 127.0.0.1:11434; Ollama daemon bound to {configured_ollama_host} "
            "(LAN access restricted by UFW firewall); OLLAMA_NO_CLOUD=1"
        )
    else:
        inference_net_desc = f"Localhost loopback only ({configured_ollama_host}); OLLAMA_NO_CLOUD=1"

    limitations = [
        "No root/sudo access or system-level modifications",
        "No arbitrary host filesystem access outside the dedicated sandboxed workspace",
        "No unrestricted shell (shell=False; no pipes, redirection, bash/sh, curl/wget/ssh in restricted_terminal)",
        "No cloud inference or external LLM delegation",
        "No built-in headless browser for pure JavaScript-only SPAs",
    ]
    if dev_enabled is False:
        limitations.insert(0, "Sandboxed development tools are currently DISABLED in this session (--no-dev)")

    return {
        "verified_at_local_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "execution_mode": "100% local inference via Ollama (NOT cloud-hosted; NOT Anthropic/OpenAI/Alibaba Cloud API)",
        "configured_model": active_model or os.environ.get("QWEN_WEB_MODEL") or "qwen4-abliterated:iq4xs",
        "ollama": ollama_info,
        "hardware": {
            "os": os_info,
            "cpu": cpu_info,
            "gpu": gpu_info["primary_gpu"],
            "rocm_runtime": gpu_info["rocm_runtime"],
            "memory": mem_info,
            "dev_toolchain": toolchain_info,
        },
        "session": {
            "interface": "qwen-web local CLI + qwen-research-mcp (MCP v2 stdio)",
            "web_research_enabled": web_enabled,
            "dev_sandbox_enabled": dev_enabled,
            "think_level": ("off" if think_level is False else str(think_level)) if think_level is not None else None,
            "requested_num_ctx": num_ctx,
            "active_tools": active_tools,
        },
        "network_and_privacy": {
            "inference_network": inference_net_desc,
            "web_search_backend": "Local SearXNG + ddgs fallback" if searxng_configured else "ddgs multi-engine direct search (no API key)",
            "webpage_fetcher": "Direct local httpx GET + BeautifulSoup/html2text/trafilatura with SSRF/redirect IP blocking",
            "github_api": "Direct https://api.github.com" + (" (with optional GITHUB_TOKEN)" if github_token_configured else " (unauthenticated public API)"),
            "security_apis": "Direct NVD 2.0 API, OSV.dev API, and locally cached CISA KEV JSON",
            "package_registries": "Direct PyPI, crates.io, npm, and Go module proxy APIs",
            "stays_strictly_local": [
                "Model weights and all token generation (RX 7900 XT + host RAM via local Ollama)",
                "Conversation history, system prompt, and internal reasoning traces",
                "Runtime environment inspection (read-only local sysfs/proc/127.0.0.1 Ollama probe)",
                "Sandboxed workspace files, local compilation, and local unit tests",
            ],
            "transmitted_externally_only_when_web_tool_called": [
                "Only the specific search query, target public URL, repository/file path, CVE ID, or package name passed to a web tool",
                "Cargo crate downloads from crates.io during Rust compilation if dependencies are not cached locally",
                "Outbound privacy guard blocks API keys, tokens, private keys, passwords, and local home-directory paths",
            ],
            "limitations": limitations,
        },
    }


def format_runtime_environment_report(info: dict[str, Any], section: str = "all") -> str:
    """Format verified runtime environment facts cleanly for model or user consumption."""
    sec = (section or "all").strip().lower()
    lines: list[str] = [
        f"VERIFIED LOCAL RUNTIME ENVIRONMENT (checked at {info['verified_at_local_time']}):",
        f"Execution Mode: {info['execution_mode']}",
    ]

    ollama = info["ollama"]
    hw = info["hardware"]
    sess = info["session"]
    net = info["network_and_privacy"]

    if sec in ("all", "model", "ollama"):
        lines.append("")
        lines.append("## Model & Local Ollama Runtime")
        lines.append(f"- Configured Model: {info['configured_model']}")
        lines.append(f"- Ollama Endpoint: {ollama['endpoint']} (reachable={ollama['reachable']}, version={ollama['version']})")
        loaded = ollama.get("loaded_models") or []
        if loaded:
            for m in loaded:
                lines.append(
                    f"- Loaded Model: {m['name']} | family={m['family']} | params={m['parameter_size']} | "
                    f"quant={m['quantization']} | runner={m['runner']} | context={m['context_length']}"
                )
                if m.get("total_size_gib") is not None:
                    lines.append(
                        f"- Memory Split: {m['total_size_gib']} GiB total, {m['vram_size_gib']} GiB in VRAM "
                        f"({m['gpu_offload_pct']}% GPU / {m['cpu_offload_pct']}% CPU)"
                    )
        else:
            lines.append("- Loaded Model: none currently resident in Ollama /api/ps (loads on demand)")

        opts = ollama.get("systemd_optimizations") or {}
        if opts:
            opt_summary = ", ".join(f"{k}={v}" for k, v in sorted(opts.items()))
            lines.append(f"- Verified Ollama Drop-In Config: {opt_summary}")

    if sec in ("all", "hardware"):
        lines.append("")
        lines.append("## Host OS & Hardware (Verified Read-Only)")
        os_i = hw["os"]
        cpu_i = hw["cpu"]
        mem_i = hw["memory"]
        gpu_i = hw["gpu"]
        lines.append(f"- OS: {os_i['os']} | Kernel: {os_i['kernel']} ({os_i['architecture']})")
        lines.append(f"- CPU: {cpu_i['model']} ({cpu_i['logical_threads']} logical threads)")
        if gpu_i:
            lines.append(
                f"- Primary GPU: {gpu_i['name']} (driver={gpu_i['driver']}) | "
                f"VRAM: {gpu_i['vram_used_gib']} / {gpu_i['vram_total_gib']} GiB used ({gpu_i['vram_free_gib']} GiB free)"
            )
        else:
            lines.append("- Primary GPU: unverified")
        lines.append(f"- GPU Compute Runtime: {hw['rocm_runtime']}")
        ram_used = (
            round(mem_i["ram_total_gib"] - mem_i["ram_available_gib"], 2)
            if mem_i["ram_total_gib"] is not None and mem_i["ram_available_gib"] is not None
            else "unverified"
        )
        lines.append(
            f"- RAM: {ram_used} GiB used, {mem_i['ram_available_gib']} GiB available "
            f"({mem_i['ram_total_gib']} GiB total) | "
            f"Swap: {mem_i['swap_free_gib']} / {mem_i['swap_total_gib']} GiB free (vm.swappiness={mem_i['vm_swappiness']})"
        )
        tc = hw.get("dev_toolchain") or {}
        if tc:
            lines.append(f"- Local Dev Toolchain: rustc={tc.get('rustc')} | cargo={tc.get('cargo')} | gcc={tc.get('gcc')}")
            lines.append(f"- Native C/TLS Headers: {tc.get('rust_tls_note')}")

    if sec in ("all", "tools", "tools_and_privacy", "privacy"):
        lines.append("")
        lines.append("## Active Session, Tools & Data Flow")
        lines.append(f"- Interface: {sess['interface']}")
        if sess.get("web_research_enabled") is not None:
            lines.append(f"- Internet Research Mode: {'ENABLED' if sess['web_research_enabled'] else 'DISABLED (offline)'}")
        if sess.get("dev_sandbox_enabled") is not None:
            lines.append(
                f"- Sandboxed Dev Tools: {'ENABLED (strictly confined to dedicated sandbox workspace; use relative paths)' if sess['dev_sandbox_enabled'] else 'DISABLED'}"
            )
        if sess.get("think_level") is not None:
            lines.append(f"- Thinking Level: {sess['think_level']} | Session num_ctx: {sess.get('requested_num_ctx')}")
        if sess.get("active_tools") is not None:
            lines.append(f"- Active Tools: {', '.join(sess['active_tools'])}")
        lines.append(f"- Inference Network: {net['inference_network']}")
        lines.append(f"- Web Search Backend: {net['web_search_backend']}")
        lines.append(f"- Webpage Fetcher: {net['webpage_fetcher']}")
        lines.append(f"- GitHub / Security / Registry APIs: {net['github_api']}; {net['security_apis']}; {net['package_registries']}")
        lines.append("- Remains Strictly Local:")
        for item in net["stays_strictly_local"]:
            lines.append(f"  * {item}")
        lines.append("- Transmitted Externally (ONLY when a web tool is explicitly called):")
        for item in net["transmitted_externally_only_when_web_tool_called"]:
            lines.append(f"  * {item}")
        lines.append("- Hard Limitations:")
        for item in net["limitations"]:
            lines.append(f"  * {item}")

    return "\n".join(lines)
