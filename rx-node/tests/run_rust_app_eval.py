"""End-to-end evaluation of qwen4-abliterated:iq4xs autonomously building and verifying a Rust app."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from qwen_web_research.agent import ResearchAgent
from qwen_web_research.dev_tools import get_workspace_root

USER_PROMPT = (
    "Fais-moi une application complète en Rust dans le workspace sandbox (par exemple dans le dossier `qwen-console`) "
    "qui me donne l'option de :\n"
    "1. Chatter avec toi (via l'API locale Ollama sur 127.0.0.1:11434, modèle `qwen4-abliterated:iq4xs`).\n"
    "2. Gérer tes options de contexte (`num_ctx`) et de profondeur de réflexion (`think`: off / low / high / xhigh).\n"
    "3. Avoir une moyenne de tokens par seconde (tok/s) calculée et affichée pour chacun des modes de profondeur.\n"
    "4. Pouvoir t'éteindre et t'allumer (charger/décharger le modèle dans Ollama via `keep_alive: 0` et préchauffage, sans root).\n"
    "5. Voir si tu es actif (`/api/ps`), ton adresse IP locale et ton port (`127.0.0.1:11434`), ainsi que l'historique de tes recherches.\n\n"
    "Vérifie les versions/API des crates sur crates.io / docs.rs si nécessaire (n'oublie pas que les headers OpenSSL système ne sont pas installés — privilégie pure-Rust / rustls ou HTTP local), "
    "écris tous les fichiers complets sans placeholders, ajoute des tests unitaires pour la logique métier (moyennes tok/s par mode, configuration, historique de recherches, parsing des réponses Ollama), "
    "compile avec `compile_code` (`check` puis `build`) et vérifie les tests avec `run_tests` jusqu'à ce que tout passe avec exit_code=0."
)


def read_vram_mib() -> tuple[float, float]:
    try:
        used = int(Path("/sys/class/drm/card1/device/mem_info_vram_used").read_text().strip()) / (1024 * 1024)
        total = int(Path("/sys/class/drm/card1/device/mem_info_vram_total").read_text().strip()) / (1024 * 1024)
        return round(used, 1), round(total, 1)
    except Exception:
        return 0.0, 0.0


async def main() -> None:
    workspace = get_workspace_root()

    def on_tool_start(name: str, args: dict) -> None:
        summary_args = {
            k: (f"<{len(v)} chars>" if k == "content" and isinstance(v, str) else v)
            for k, v in args.items()
        }
        print(f"  -> TOOL {name}({summary_args})", flush=True)

    def on_tool_end(name: str, args: dict, output: str, dt: float) -> None:
        first_line = output.splitlines()[0] if output.splitlines() else ""
        print(f"     done in {dt:.2f}s | {first_line[:120]}", flush=True)

    def on_status(msg: str) -> None:
        print(f"  ! STATUS: {msg}", flush=True)

    print("=== Starting Autonomous Rust App Build Evaluation ===", flush=True)
    async with ResearchAgent(
        web_enabled=True,
        dev_enabled=True,
        workspace=workspace,
        think="low",
        max_rounds=28,
    ) as agent:
        result = await agent.ask(
            USER_PROMPT,
            on_tool_start=on_tool_start,
            on_tool_end=on_tool_end,
            on_status=on_status,
        )

    vram_used, vram_total = read_vram_mib()
    report = {
        "workspace": str(workspace),
        "answer": result.answer,
        "tool_events": result.tool_events,
        "sources": result.sources,
        "stats": {
            "elapsed_seconds": round(result.stats.elapsed_seconds, 2),
            "prompt_tokens": result.stats.prompt_tokens,
            "eval_tokens": result.stats.eval_tokens,
            "tokens_per_second": round(result.stats.tokens_per_second, 1),
            "tool_calls_made": result.stats.tool_calls_made,
            "rounds": result.stats.rounds,
            "thinking_chars": result.stats.thinking_chars,
            "loop_interrupted": result.stats.loop_interrupted,
            "vram_used_mib": vram_used,
            "vram_total_mib": vram_total,
        },
    }
    out = Path(__file__).resolve().parents[1] / "docs" / "rust_app_eval.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n=== FINAL ANSWER ===\n" + result.answer, flush=True)
    print("\n=== STATS ===", json.dumps(report["stats"], indent=2), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
