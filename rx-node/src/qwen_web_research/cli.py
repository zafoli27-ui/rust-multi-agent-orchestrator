"""Interactive and one-shot CLI wrapper (`qwen-web`) for local Qwen4 with autonomous internet access."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.text import Text

from .agent import (
    DEFAULT_MAX_ROUNDS,
    DEFAULT_MODEL,
    DEFAULT_NUM_CTX,
    DEFAULT_THINK,
    ResearchAgent,
)
from .skills import list_skills_text

HISTORY_PATH = Path.home() / ".cache" / "qwen-web-research" / "cli_history.txt"

TOOL_ICONS = {
    "get_runtime_environment": "[blue]ENV[/blue]",
    "list_skills": "[cyan]SKILLS[/cyan]",
    "get_skill_instructions": "[cyan]SKILL[/cyan]",
    "audit_ai_slop": "[yellow]AUDIT[/yellow]",
    "web_search": "[cyan]SEARCH[/cyan]",
    "fetch_webpage": "[green]FETCH[/green]",
    "github_search": "[magenta]GITHUB[/magenta]",
    "security_lookup": "[red]SECURITY[/red]",
    "verify_package": "[yellow]REGISTRY[/yellow]",
    "read_file": "[cyan]READ[/cyan]",
    "write_file": "[green]WRITE[/green]",
    "list_directory": "[blue]LIST[/blue]",
    "compile_code": "[yellow]COMPILE[/yellow]",
    "run_tests": "[magenta]TEST[/magenta]",
    "restricted_terminal": "[white]TERM[/white]",
}


def _format_tool_args(args: dict[str, Any]) -> str:
    parts = []
    for k, v in args.items():
        if v is None:
            continue
        if k == "content" and isinstance(v, str) and len(v) > 80:
            parts.append(f"content=<{len(v):,} chars>")
            continue
        s = str(v)
        if len(s) > 70:
            s = s[:67] + "..."
        parts.append(f"{k}={s!r}")
    return ", ".join(parts)


async def _run_turn(
    agent: ResearchAgent,
    prompt: str,
    *,
    console: Console,
    show_thinking: bool,
    verbose: bool,
    json_mode: bool,
) -> int:
    in_thinking = False
    in_answer = False
    printed_thinking_banner = False

    def on_thinking_delta(delta: str) -> None:
        nonlocal in_thinking, printed_thinking_banner
        if json_mode:
            return
        if show_thinking:
            if not in_thinking:
                console.print("\n[dim]--- thinking ---[/dim]")
                in_thinking = True
            console.print(Text(delta, style="dim"), end="", soft_wrap=True)
        elif not printed_thinking_banner:
            console.print("[dim]Thinking...[/dim]", end="\r")
            printed_thinking_banner = True

    def on_content_delta(delta: str) -> None:
        nonlocal in_thinking, in_answer, printed_thinking_banner
        if json_mode:
            return
        if in_thinking:
            console.print("\n[dim]--- end thinking ---[/dim]\n")
            in_thinking = False
        if printed_thinking_banner and not in_answer:
            console.print(" " * 20, end="\r")
            printed_thinking_banner = False
        if not in_answer:
            in_answer = True
        console.print(delta, end="", markup=False, highlight=False, soft_wrap=True)

    def on_tool_start(name: str, args: dict[str, Any]) -> None:
        nonlocal in_thinking, in_answer, printed_thinking_banner
        if json_mode:
            return
        if in_thinking:
            console.print("\n[dim]--- end thinking ---[/dim]")
            in_thinking = False
        if in_answer:
            console.print()
            in_answer = False
        if printed_thinking_banner:
            console.print(" " * 20, end="\r")
            printed_thinking_banner = False
        badge = TOOL_ICONS.get(name, f"[blue]{name}[/blue]")
        console.print(f"  -> {badge} [bold]{name}[/bold]({_format_tool_args(args)})")

    def on_tool_end(name: str, args: dict[str, Any], output: str, dt: float) -> None:
        if json_mode:
            return
        if "PASSED (exit_code=0)" in output:
            status_hint = f"[green]PASSED[/green], {len(output):,} chars"
        elif "FAILED (exit_code=" in output:
            status_hint = f"[red]FAILED[/red], {len(output):,} chars"
        elif output.startswith(("Blocked", "Error:", "Failed", "HTTP ")):
            status_hint = "[yellow]blocked/error[/yellow]"
        else:
            status_hint = f"{len(output):,} chars"
        console.print(f"     [dim]done in {dt:.2f}s ({status_hint})[/dim]")

    def on_status(msg: str) -> None:
        if not json_mode:
            console.print(f"[yellow]! {msg}[/yellow]")

    result = await agent.ask(
        prompt,
        on_thinking_delta=on_thinking_delta,
        on_content_delta=on_content_delta,
        on_tool_start=on_tool_start,
        on_tool_end=on_tool_end,
        on_status=on_status,
    )

    if json_mode:
        payload = {
            "model": agent.model,
            "web_enabled": agent.web_enabled,
            "think": agent.think,
            "answer": result.answer,
            "thinking": result.thinking,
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
            },
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if in_answer or in_thinking:
        console.print()

    if verbose:
        s = result.stats
        console.print(
            f"\n[dim]Stats: {s.elapsed_seconds:.2f}s | {s.tokens_per_second:.1f} tok/s | "
            f"prompt={s.prompt_tokens} eval={s.eval_tokens} | tools={s.tool_calls_made} | "
            f"think_chars={s.thinking_chars}[/dim]"
        )

    return 0


def _print_help(console: Console) -> None:
    help_md = """**Interactive Commands**
- `/web` / `/noweb` — Enable or disable external internet research tools
- `/dev` / `/nodev` — Enable or disable sandboxed development tools
- `/skill <name|off>` — Activate a specialized skill (`outreach-email`, `cv-review`) or turn it off
- `/skills` — List available specialized skills
- `/workspace` — Show dedicated sandboxed workspace path
- `/think <off|low|high|xhigh>` — Set Qwen4 reasoning level (default: `low`)
- `/thinking` — Toggle displaying internal thinking stream
- `/tools` — Show active MCP tools
- `/env` — Display verified local runtime, hardware, Ollama & privacy snapshot
- `/sources` — Show URLs retrieved during this session
- `/stats` — Show timing and token statistics
- `/reset` — Clear conversation history
- `/quit` or `/exit` — Exit"""
    console.print(Panel(Markdown(help_md), title="qwen-web help", border_style="cyan"))


async def _interactive_loop(
    agent: ResearchAgent,
    *,
    console: Console,
    show_thinking: bool,
    verbose: bool,
) -> int:
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    session: PromptSession[str] = PromptSession(history=FileHistory(str(HISTORY_PATH)))

    mode_str = "[green]WEB ON[/green]" if agent.web_enabled else "[yellow]OFFLINE[/yellow]"
    dev_str = "[green]DEV SANDBOX ON[/green]" if agent.dev_enabled else "[yellow]DEV OFF[/yellow]"
    skill_str = f"[magenta]{agent.active_skill}[/magenta]" if agent.active_skill else "[dim]none[/dim]"
    think_str = str(agent.think) if agent.think is not False else "off"
    console.print(
        Panel(
            f"[bold]{agent.model}[/bold] | {mode_str} | {dev_str} | Skill: {skill_str} | Think: [cyan]{think_str}[/cyan] | "
            f"Context: [cyan]{agent.num_ctx:,}[/cyan]\n"
            f"Workspace: [dim]{agent.workspace_root}[/dim]\n"
            f"Tools: [dim]{', '.join(agent.tool_names) or 'none'}[/dim]\n"
            "Type a question, `/help` for commands, or `/quit` to exit.",
            title="qwen-web — Local Qwen4 Autonomous Research & Verified Dev",
            border_style="blue",
        )
    )

    while True:
        try:
            user_input = (await session.prompt_async("\nqwen-web> ")).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Bye.[/dim]")
            return 0

        if not user_input:
            continue

        if user_input.startswith("/"):
            parts = user_input.split(maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""

            if cmd in ("/quit", "/exit", "/q"):
                console.print("[dim]Bye.[/dim]")
                return 0
            if cmd == "/help":
                _print_help(console)
                continue
            if cmd == "/web":
                agent.set_web_enabled(True)
                await agent.start_mcp()
                console.print("[green]Internet research ENABLED.[/green]")
                continue
            if cmd == "/noweb":
                agent.set_web_enabled(False)
                console.print("[yellow]Internet research DISABLED (offline mode).[/yellow]")
                continue
            if cmd == "/dev":
                agent.set_dev_enabled(True)
                console.print(f"[green]Sandboxed dev tools ENABLED[/green] ({agent.workspace_root}).")
                continue
            if cmd == "/nodev":
                agent.set_dev_enabled(False)
                console.print("[yellow]Sandboxed dev tools DISABLED.[/yellow]")
                continue
            if cmd == "/workspace":
                console.print(f"Sandbox workspace: [cyan]{agent.workspace_root}[/cyan]")
                continue
            if cmd == "/skills":
                console.print(list_skills_text())
                continue
            if cmd == "/skill":
                if not arg:
                    console.print(f"Active skill: [magenta]{agent.active_skill or 'none'}[/magenta]. Usage: `/skill outreach-email|cv-review|off`")
                    continue
                try:
                    agent.set_skill(arg)
                    console.print(f"Active skill set to [magenta]{agent.active_skill or 'none'}[/magenta].")
                except ValueError as exc:
                    console.print(f"[red]{exc}[/red]")
                continue
            if cmd == "/think":
                if not arg:
                    console.print(f"Current think level: [cyan]{agent.think}[/cyan]. Usage: `/think off|low|high|xhigh`")
                    continue
                try:
                    agent.set_think(arg)
                    console.print(f"Think level set to [cyan]{agent.think if agent.think is not False else 'off'}[/cyan].")
                except ValueError as exc:
                    console.print(f"[red]{exc}[/red]")
                continue
            if cmd == "/thinking":
                show_thinking = not show_thinking
                console.print(f"Display thinking stream: [cyan]{'ON' if show_thinking else 'OFF'}[/cyan].")
                continue
            if cmd == "/tools":
                console.print("Active MCP tools: " + (", ".join(agent.tool_names) or "(none connected)"))
                continue
            if cmd == "/env":
                console.print(Panel(agent.get_runtime_report("all"), title="Verified Local Runtime", border_style="green"))
                continue
            if cmd == "/sources":
                if not agent.session_sources:
                    console.print("[dim]No external URLs retrieved in this session yet.[/dim]")
                else:
                    for i, u in enumerate(agent.session_sources, 1):
                        console.print(f"  {i}. {u}")
                continue
            if cmd == "/stats":
                if agent.last_stats:
                    s = agent.last_stats
                    console.print(
                        f"Last turn: {s.elapsed_seconds:.2f}s | {s.tokens_per_second:.1f} tok/s | "
                        f"prompt={s.prompt_tokens} eval={s.eval_tokens} | tools={s.tool_calls_made}"
                    )
                console.print(
                    f"Session totals: prompt={agent.total_prompt_tokens} eval={agent.total_eval_tokens} | "
                    f"messages={len(agent.messages)}"
                )
                continue
            if cmd == "/reset":
                agent.reset_conversation()
                console.print("[cyan]Conversation history cleared.[/cyan]")
                continue

            console.print(f"[red]Unknown command: {cmd}[/red]. Type `/help`.")
            continue

        try:
            await _run_turn(
                agent,
                user_input,
                console=console,
                show_thinking=show_thinking,
                verbose=verbose,
                json_mode=False,
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted.[/yellow]")
        except Exception as exc:
            console.print(f"\n[red]Error: {exc}[/red]")


async def _async_main(args: argparse.Namespace) -> int:
    console = Console(stderr=args.json)
    think_val: str | bool = False if args.think == "off" else args.think

    agent = ResearchAgent(
        model=args.model,
        ollama_url=args.ollama_url,
        num_ctx=args.num_ctx,
        think=think_val,
        web_enabled=not args.no_web,
        dev_enabled=not args.no_dev,
        active_skill=args.skill,
        workspace=args.workspace,
        max_rounds=args.max_rounds,
    )

    try:
        await agent.start_mcp()

        if args.prompt:
            prompt_text = " ".join(args.prompt).strip()
            return await _run_turn(
                agent,
                prompt_text,
                console=console,
                show_thinking=args.show_thinking,
                verbose=args.verbose,
                json_mode=args.json,
            )
        if not sys.stdin.isatty():
            piped = sys.stdin.read().strip()
            if piped:
                return await _run_turn(
                    agent,
                    piped,
                    console=console,
                    show_thinking=args.show_thinking,
                    verbose=args.verbose,
                    json_mode=args.json,
                )
        return await _interactive_loop(
            agent,
            console=console,
            show_thinking=args.show_thinking,
            verbose=args.verbose,
        )
    finally:
        await agent.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="qwen-web",
        description="Local Qwen4 CLI with autonomous internet research via MCP.",
    )
    parser.add_argument("prompt", nargs="*", help="Optional one-shot prompt. Omit for interactive chat.")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help=f"Ollama model name (default: {DEFAULT_MODEL}).")
    parser.add_argument("--ollama-url", default=None, help="Local Ollama URL (default: http://127.0.0.1:11434).")
    parser.add_argument(
        "--think",
        choices=["off", "low", "high", "xhigh"],
        default=DEFAULT_THINK,
        help=f"Qwen4 thinking level (default: {DEFAULT_THINK}).",
    )
    parser.add_argument("--no-web", action="store_true", help="Disable external internet research tools (offline mode).")
    parser.add_argument("--no-dev", action="store_true", help="Disable sandboxed development tools.")
    parser.add_argument("--skill", default=None, help="Activate a specialized skill (e.g. 'outreach-email', 'cv-review').")
    parser.add_argument("--workspace", default=None, help="Dedicated sandboxed workspace directory for dev tools.")
    parser.add_argument("--num-ctx", type=int, default=DEFAULT_NUM_CTX, help=f"Context length (default: {DEFAULT_NUM_CTX}).")
    parser.add_argument("--max-rounds", type=int, default=DEFAULT_MAX_ROUNDS, help=f"Max tool rounds per turn (default: {DEFAULT_MAX_ROUNDS}).")
    parser.add_argument("--show-thinking", action="store_true", help="Print the model's thinking stream.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show timing, tok/s, and token statistics.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON (one-shot mode).")

    args = parser.parse_args()
    raise SystemExit(asyncio.run(_async_main(args)))


if __name__ == "__main__":
    main()
