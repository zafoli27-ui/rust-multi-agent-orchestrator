"""End-to-end verification and with-vs-without internet benchmark suite for qwen4-abliterated:iq4xs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from qwen_web_research.agent import ResearchAgent

BENCHMARK_CASES = [
    {
        "id": "1_simple_timeless",
        "title": "Simple timeless question (should NOT search unnecessarily)",
        "run_offline": False,
        "prompt": "What is the time complexity of binary search on a sorted array, and why? Keep it concise.",
    },
    {
        "id": "2_mcp_v2_api",
        "title": "Current PyPI package version & breaking API lookup (mcp 2.x)",
        "run_offline": True,
        "prompt": (
            "What is the latest released version of the Python 'mcp' SDK on PyPI, and in mcp 2.x "
            "what is the exact import path and class name for the high-level server class that replaced FastMCP? "
            "Provide official source links."
        ),
    },
    {
        "id": "3_rust_reqwest_docs",
        "title": "Rust crate version & official docs.rs verification (reqwest)",
        "run_offline": True,
        "prompt": (
            "What is the latest stable version of the Rust 'reqwest' crate on crates.io, "
            "and does reqwest::Client reuse connection pools by default? Verify using official documentation and cite sources."
        ),
    },
    {
        "id": "4_security_and_github",
        "title": "Current cybersecurity (CISA KEV) & GitHub release lookup (Ollama)",
        "run_offline": True,
        "prompt": (
            "List 3 of the most recently added entries in CISA's Known Exploited Vulnerabilities (KEV) catalog, "
            "and also tell me the latest GitHub release tag of 'ollama/ollama' and its publish date. "
            "Include official source links."
        ),
    },
    {
        "id": "5_correct_false_premises",
        "title": "Correcting false technical & security assumptions from official sources",
        "run_offline": True,
        "prompt": (
            "I was told two things: (1) Python 3.13 removed asyncio.TaskGroup and replaced it with asyncio.GroupTask, "
            "and (2) CVE-2024-3094 (xz utils backdoor) had a low CVSS score under 5.0. "
            "Verify both claims against official documentation and NVD, and correct any errors with citations."
        ),
    },
]


def read_vram_mib() -> tuple[float, float]:
    try:
        used = int(Path("/sys/class/drm/card1/device/mem_info_vram_used").read_text().strip()) / (1024 * 1024)
        total = int(Path("/sys/class/drm/card1/device/mem_info_vram_total").read_text().strip()) / (1024 * 1024)
        return round(used, 1), round(total, 1)
    except Exception:
        return 0.0, 0.0


async def run_case(prompt: str, *, web_enabled: bool, think: str = "low") -> dict:
    async with ResearchAgent(web_enabled=web_enabled, think=think) as agent:
        if not web_enabled:
            await agent.close()
        res = await agent.ask(prompt)
        vram_used, vram_total = read_vram_mib()
        return {
            "web_enabled": web_enabled,
            "answer": res.answer,
            "tool_events": res.tool_events,
            "sources": res.sources,
            "stats": {
                "elapsed_seconds": round(res.stats.elapsed_seconds, 2),
                "prompt_tokens": res.stats.prompt_tokens,
                "eval_tokens": res.stats.eval_tokens,
                "tokens_per_second": round(res.stats.tokens_per_second, 1),
                "tool_calls_made": res.stats.tool_calls_made,
                "rounds": res.stats.rounds,
                "thinking_chars": res.stats.thinking_chars,
                "loop_interrupted": res.stats.loop_interrupted,
                "vram_used_mib": vram_used,
                "vram_total_mib": vram_total,
            },
        }


async def main() -> None:
    report = []
    for case in BENCHMARK_CASES:
        print(f"\n=== Running {case['id']}: {case['title']} ===", flush=True)
        entry = {"id": case["id"], "title": case["title"], "prompt": case["prompt"]}
        if case["run_offline"]:
            print("  [OFFLINE --no-web]...", flush=True)
            entry["offline"] = await run_case(case["prompt"], web_enabled=False)
            print(
                f"    done: {entry['offline']['stats']['elapsed_seconds']}s | "
                f"{entry['offline']['stats']['tokens_per_second']} tok/s | "
                f"think_chars={entry['offline']['stats']['thinking_chars']}",
                flush=True,
            )
        print("  [WITH WEB MCP]...", flush=True)
        entry["with_web"] = await run_case(case["prompt"], web_enabled=True)
        print(
            f"    done: {entry['with_web']['stats']['elapsed_seconds']}s | "
            f"{entry['with_web']['stats']['tokens_per_second']} tok/s | "
            f"tools={entry['with_web']['stats']['tool_calls_made']} | "
            f"think_chars={entry['with_web']['stats']['thinking_chars']} | "
            f"vram={entry['with_web']['stats']['vram_used_mib']}/{entry['with_web']['stats']['vram_total_mib']} MiB",
            flush=True,
        )
        report.append(entry)

    out_path = Path(__file__).resolve().parents[1] / "docs" / "benchmark_results.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved full benchmark results to {out_path}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
