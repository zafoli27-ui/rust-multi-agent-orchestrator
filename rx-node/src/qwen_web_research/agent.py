"""Ollama + MCP autonomous tool-execution engine with streaming, dedup, transactional history, and sandboxed dev support."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from mcp import ClientSession, StdioServerParameters, stdio_client

from .dev_tools import get_workspace_root
from .prompts import build_system_prompt
from .runtime_env import collect_runtime_environment, format_runtime_environment_report
from .skills import discover_skills

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen4-abliterated:iq4xs"
DEFAULT_NUM_CTX = 32768
DEFAULT_THINK = "low"
DEFAULT_MAX_ROUNDS = 25

LOCAL_ENV_TOOLS = frozenset({"get_runtime_environment", "list_skills", "get_skill_instructions", "audit_ai_slop"})
WEB_TOOLS = frozenset({"web_search", "fetch_webpage", "github_search", "security_lookup", "verify_package"})
DEV_TOOLS = frozenset({"read_file", "write_file", "list_directory", "compile_code", "run_tests", "restricted_terminal"})
URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+")


@dataclass
class TurnStats:
    elapsed_seconds: float = 0.0
    prompt_tokens: int = 0
    eval_tokens: int = 0
    eval_duration_ns: int = 0
    tool_calls_made: int = 0
    rounds: int = 0
    loop_interrupted: bool = False
    thinking_chars: int = 0
    last_done_reason: str = ""

    @property
    def tokens_per_second(self) -> float:
        if self.eval_duration_ns <= 0:
            return 0.0
        return self.eval_tokens / (self.eval_duration_ns / 1e9)


@dataclass
class TurnResult:
    answer: str
    thinking: str
    tool_events: list[dict[str, Any]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    stats: TurnStats = field(default_factory=TurnStats)


def _detect_repetition_loop(text: str) -> bool:
    """Detect pathological verbatim repetition inside a thinking stream."""
    if len(text) < 1200:
        return False
    tail = text[-1200:]
    probe = tail[-120:-40].strip()
    if len(probe) >= 50 and tail.count(probe) >= 4:
        return True
    lines = [ln.strip() for ln in tail.splitlines() if len(ln.strip()) >= 30]
    if len(lines) >= 8 and lines.count(lines[-1]) >= 5:
        return True
    return False


def _extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for raw in URL_RE.findall(text or ""):
        cleaned = raw.rstrip(".,;:!?")
        parsed = urlparse(cleaned)
        if not parsed.netloc or parsed.hostname == "errors.pydantic.dev":
            continue
        if cleaned not in found:
            found.append(cleaned)
    return found


def _mcp_tool_to_ollama(tool: Any) -> dict[str, Any]:
    schema = getattr(tool, "inputSchema", None) or {"type": "object", "properties": {}}
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": schema,
        },
    }


def _validate_local_ollama_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid OLLAMA_HOST scheme: {url}")
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"Refusing non-local Ollama URL '{url}' for security/privacy. "
            "All inference must remain local on 127.0.0.1."
        )
    return url.rstrip("/")


class ResearchAgent:
    """Manages local Ollama chat turns, verified runtime awareness, web research, and sandboxed dev tools."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        ollama_url: str | None = None,
        num_ctx: int = DEFAULT_NUM_CTX,
        think: str | bool = DEFAULT_THINK,
        web_enabled: bool = True,
        dev_enabled: bool = True,
        active_skill: str | None = None,
        workspace: str | Path | None = None,
        max_rounds: int = DEFAULT_MAX_ROUNDS,
        temperature: float = 0.6,
        top_p: float = 0.95,
        max_thinking_chars: int = 16000,
    ) -> None:
        raw_url = ollama_url or os.environ.get("OLLAMA_HOST") or DEFAULT_OLLAMA_URL
        if not raw_url.startswith(("http://", "https://")):
            raw_url = f"http://{raw_url}"
        self.ollama_url = _validate_local_ollama_url(raw_url)
        self.model = model
        self.num_ctx = num_ctx
        self.think: str | bool = think
        self.web_enabled = web_enabled
        self.dev_enabled = dev_enabled
        self.active_skill: str | None = None
        if active_skill:
            self._validate_skill_name(active_skill)
            self.active_skill = active_skill.strip().lower()
        self.workspace_root: Path = get_workspace_root(workspace)
        self.max_rounds = max(1, max_rounds)
        self.temperature = temperature
        self.top_p = top_p
        self.max_thinking_chars = max_thinking_chars

        self._exit_stack: AsyncExitStack | None = None
        self._mcp_session: ClientSession | None = None
        self._all_ollama_tools: list[dict[str, Any]] = []
        self._all_mcp_tool_names: list[str] = []

        self._env_snapshot: dict[str, Any] = self._collect_live_env()
        self.messages: list[dict[str, Any]] = []
        self.session_sources: list[str] = []
        self.last_stats: TurnStats | None = None
        self.total_prompt_tokens: int = 0
        self.total_eval_tokens: int = 0
        self.reset_conversation()

    def _collect_live_env(self) -> dict[str, Any]:
        return collect_runtime_environment(
            ollama_url=self.ollama_url,
            active_model=self.model,
            web_enabled=self.web_enabled,
            dev_enabled=self.dev_enabled,
            think_level=self.think,
            num_ctx=self.num_ctx,
            active_tools=self.tool_names if self._all_mcp_tool_names else None,
        )

    def get_runtime_report(self, section: str = "all") -> str:
        """Return a fresh, verified read-only runtime report including live session state."""
        self._env_snapshot = self._collect_live_env()
        return format_runtime_environment_report(self._env_snapshot, section=section)

    @property
    def tool_names(self) -> list[str]:
        allowed = set(LOCAL_ENV_TOOLS)
        if self.web_enabled:
            allowed.update(WEB_TOOLS)
        if self.dev_enabled:
            allowed.update(DEV_TOOLS)
        return [n for n in self._all_mcp_tool_names if n in allowed]

    def _active_ollama_tools(self) -> list[dict[str, Any]]:
        allowed = set(self.tool_names)
        return [t for t in self._all_ollama_tools if t.get("function", {}).get("name") in allowed]

    @staticmethod
    def _validate_skill_name(skill_name: str) -> str:
        norm = skill_name.strip().lower()
        available = discover_skills()
        if norm not in available:
            avail = ", ".join(sorted(available.keys())) or "none"
            raise ValueError(f"Unknown skill '{skill_name}'. Available skills: {avail}")
        return norm

    def set_skill(self, skill_name: str | None) -> None:
        if skill_name is None or skill_name.strip().lower() in ("", "off", "none"):
            self.active_skill = None
        else:
            self.active_skill = self._validate_skill_name(skill_name)
        self._refresh_system_prompt()

    def _refresh_system_prompt(self) -> None:
        self._env_snapshot = self._collect_live_env()
        prompt_text = build_system_prompt(
            web_enabled=self.web_enabled,
            dev_enabled=self.dev_enabled,
            think_level=self.think,
            num_ctx=self.num_ctx,
            active_skill=self.active_skill,
            env_info=self._env_snapshot,
        )
        if self.messages and self.messages[0].get("role") == "system":
            self.messages[0]["content"] = prompt_text
        else:
            self.messages.insert(0, {"role": "system", "content": prompt_text})

    def reset_conversation(self) -> None:
        self.messages = []
        self._refresh_system_prompt()

    def set_web_enabled(self, enabled: bool) -> None:
        self.web_enabled = enabled
        self._refresh_system_prompt()

    def set_dev_enabled(self, enabled: bool) -> None:
        self.dev_enabled = enabled
        self._refresh_system_prompt()

    def set_think(self, level: str) -> None:
        norm = level.strip().lower()
        if norm in ("false", "off", "none", "0"):
            self.think = False
        elif norm in ("low", "high", "xhigh"):
            self.think = norm
        elif norm in ("true", "on", "1"):
            self.think = "low"
        else:
            raise ValueError("Think level must be one of: off, low, high, xhigh")
        self._refresh_system_prompt()

    async def __aenter__(self) -> ResearchAgent:
        await self.start_mcp()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def start_mcp(self) -> None:
        if self._mcp_session is not None:
            return
        self._exit_stack = AsyncExitStack()
        env = dict(os.environ)
        env["QWEN_WEB_MODEL"] = self.model
        env["OLLAMA_HOST"] = self.ollama_url
        env["QWEN_DEV_WORKSPACE"] = str(self.workspace_root)
        server_params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "qwen_web_research.mcp_server", "--transport", "stdio", "--workspace", str(self.workspace_root)],
            env=env,
        )
        read_stream, write_stream = await self._exit_stack.enter_async_context(
            stdio_client(server_params, errlog=open(os.devnull, "w"))
        )
        session = await self._exit_stack.enter_async_context(ClientSession(read_stream, write_stream))
        await session.initialize()
        listed = await session.list_tools()
        self._mcp_session = session
        self._all_ollama_tools = [_mcp_tool_to_ollama(t) for t in listed.tools]
        self._all_mcp_tool_names = [t.name for t in listed.tools]
        self._refresh_system_prompt()

    async def close(self) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
            self._mcp_session = None

    def _prune_old_thinking(self) -> None:
        """Keep full visible conversation content & tool calls, but strip stale thinking from completed earlier turns."""
        for msg in self.messages[1:]:
            if msg.get("role") == "assistant" and "thinking" in msg:
                del msg["thinking"]

    def _compact_old_tool_outputs(self, *, keep_tail_messages: int = 6) -> None:
        """Trim bulky older tool payloads if context approaches 70% of num_ctx (preserving recent messages intact)."""
        est_chars = sum(len(str(m.get("content", ""))) for m in self.messages)
        char_budget = int(self.num_ctx * 3.0 * 0.70)
        if est_chars <= char_budget:
            return

        cutoff = max(1, len(self.messages) - keep_tail_messages)
        for idx in range(1, cutoff):
            msg = self.messages[idx]
            if msg.get("role") == "tool" and len(str(msg.get("content", ""))) > 1200:
                tname = msg.get("tool_name", "unknown")
                raw_text = str(msg.get("content", ""))
                first_line = raw_text.splitlines()[0] if raw_text.splitlines() else ""
                urls = _extract_urls(raw_text)[:5]
                url_note = ("\nReferenced URLs:\n" + "\n".join(f"- {u}" for u in urls)) if urls else ""
                msg["content"] = (
                    f"[Earlier tool output compacted to preserve {self.num_ctx}-token context. "
                    f"Tool: {tname} | Summary: {first_line[:180]}]{url_note}"
                )

    async def _call_mcp_tool(self, name: str, arguments: dict[str, Any]) -> str:
        if self._mcp_session is None:
            await self.start_mcp()
        assert self._mcp_session is not None

        # Longer timeout for compilation/tests (e.g., first Rust cargo build downloading crates).
        timeout_s = 260.0 if name in ("compile_code", "run_tests", "restricted_terminal") else 45.0
        result = await self._mcp_session.call_tool(name, arguments=arguments, read_timeout_seconds=timeout_s)
        parts: list[str] = []
        for item in getattr(result, "content", []) or []:
            txt = getattr(item, "text", None)
            if txt is not None:
                parts.append(txt)
            else:
                parts.append(str(item))
        output = "\n".join(parts).strip() or "(empty tool output)"

        if name == "get_runtime_environment":
            section = str(arguments.get("section") or "all")
            if section in ("all", "tools", "tools_and_privacy", "privacy"):
                think_str = "off" if self.think is False else str(self.think)
                turns = sum(1 for m in self.messages if m.get("role") == "user")
                live_session_block = (
                    "\n\n## Live Session State (Verified In-Process)\n"
                    f"- Active Model Parameter: {self.model}\n"
                    f"- Internet Research Mode: {'ENABLED' if self.web_enabled else 'DISABLED (offline — external web tools blocked)'}\n"
                    f"- Sandboxed Dev Tools: {'ENABLED (strictly confined to sandbox workspace)' if self.dev_enabled else 'DISABLED'}\n"
                    f"- Active Tools Available Right Now: {', '.join(self.tool_names)}\n"
                    f"- Thinking Level: {think_str} | Session num_ctx: {self.num_ctx}\n"
                    f"- User Turns in Current Conversation History: {turns}"
                )
                output += live_session_block

        return output

    async def _stream_ollama_step(
        self,
        *,
        include_tools: bool,
        think_override: str | bool | None = None,
        on_thinking_delta: Callable[[str], None] | None = None,
        on_content_delta: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        think_val = self.think if think_override is None else think_override
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": self.messages,
            "stream": True,
            "think": think_val,
            "options": {
                "num_ctx": self.num_ctx,
                "temperature": self.temperature,
                "top_p": self.top_p,
                "repeat_penalty": 1.0,
            },
        }
        active_tools = self._active_ollama_tools()
        if include_tools and active_tools:
            payload["tools"] = active_tools

        thinking_chunks: list[str] = []
        content_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        final_meta: dict[str, Any] = {}
        loop_detected = False

        thinking_cap = self.max_thinking_chars * (2 if think_val in ("high", "xhigh") else 1)

        timeout = httpx.Timeout(connect=10.0, read=240.0, write=30.0, pool=10.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream("POST", f"{self.ollama_url}/api/chat", json=payload) as resp:
                if resp.status_code != 200:
                    body = await resp.aread()
                    raise RuntimeError(f"Ollama API HTTP {resp.status_code}: {body.decode('utf-8', errors='replace')}")

                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    chunk = json.loads(line)
                    msg = chunk.get("message") or {}

                    t_delta = msg.get("thinking") or ""
                    if t_delta:
                        thinking_chunks.append(t_delta)
                        if on_thinking_delta:
                            on_thinking_delta(t_delta)
                        joined_len = sum(len(c) for c in thinking_chunks)
                        if joined_len > thinking_cap or (
                            joined_len >= 1200 and joined_len % 300 < len(t_delta) and _detect_repetition_loop("".join(thinking_chunks))
                        ):
                            loop_detected = True
                            break

                    c_delta = msg.get("content") or ""
                    if c_delta:
                        content_chunks.append(c_delta)
                        if on_content_delta:
                            on_content_delta(c_delta)

                    if msg.get("tool_calls"):
                        tool_calls.extend(msg["tool_calls"])

                    if chunk.get("done"):
                        final_meta = chunk
                        break

        return {
            "thinking": "".join(thinking_chunks),
            "content": "".join(content_chunks),
            "tool_calls": tool_calls,
            "meta": final_meta,
            "loop_detected": loop_detected,
        }

    async def ask(
        self,
        user_prompt: str,
        *,
        on_thinking_delta: Callable[[str], None] | None = None,
        on_content_delta: Callable[[str], None] | None = None,
        on_tool_start: Callable[[str, dict[str, Any]], None] | None = None,
        on_tool_end: Callable[[str, dict[str, Any], str, float], None] | None = None,
        on_status: Callable[[str], None] | None = None,
    ) -> TurnResult:
        if self._mcp_session is None:
            await self.start_mcp()

        self._prune_old_thinking()
        self._compact_old_tool_outputs()

        turn_start_idx = len(self.messages)
        self.messages.append({"role": "user", "content": user_prompt})

        t_start = time.monotonic()
        stats = TurnStats()
        all_thinking: list[str] = []
        tool_events: list[dict[str, Any]] = []
        turn_sources: list[str] = []
        seen_readonly_calls: set[str] = set()
        final_answer = ""
        committed = False

        try:
            for round_idx in range(1, self.max_rounds + 2):
                stats.rounds = round_idx
                if round_idx > 1:
                    self._compact_old_tool_outputs(keep_tail_messages=8)

                allow_tools = bool(self._active_ollama_tools()) and (round_idx <= self.max_rounds)
                if bool(self._active_ollama_tools()) and round_idx == self.max_rounds + 1:
                    self.messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Tool call budget reached for this turn. Summarize your exact verified progress now: "
                                "report which files were written, whether compile_code and run_tests passed or failed, "
                                "and any remaining issues honestly (never claim unverified code works)."
                            ),
                        }
                    )

                step = await self._stream_ollama_step(
                    include_tools=allow_tools,
                    on_thinking_delta=on_thinking_delta,
                    on_content_delta=on_content_delta,
                )

                if step["loop_detected"] and not step["content"] and not step["tool_calls"]:
                    stats.loop_interrupted = True
                    if on_status:
                        on_status("Detected long/repetitive reasoning loop — switching to direct response mode for this step.")
                    step = await self._stream_ollama_step(
                        include_tools=allow_tools,
                        think_override=False,
                        on_thinking_delta=None,
                        on_content_delta=on_content_delta,
                    )

                meta = step["meta"]
                stats.prompt_tokens += int(meta.get("prompt_eval_count") or 0)
                stats.eval_tokens += int(meta.get("eval_count") or 0)
                stats.eval_duration_ns += int(meta.get("eval_duration") or 0)
                if meta.get("done_reason"):
                    stats.last_done_reason = str(meta["done_reason"])

                if step["thinking"]:
                    all_thinking.append(step["thinking"])
                    stats.thinking_chars += len(step["thinking"])

                tool_calls = step["tool_calls"]
                assistant_msg: dict[str, Any] = {"role": "assistant", "content": step["content"]}
                if step["thinking"] and tool_calls:
                    assistant_msg["thinking"] = step["thinking"]
                if tool_calls:
                    assistant_msg["tool_calls"] = tool_calls
                self.messages.append(assistant_msg)

                if not tool_calls or not allow_tools:
                    final_answer = step["content"]
                    committed = True
                    break

                active_allowed = set(self.tool_names)
                for tc in tool_calls:
                    fn = tc.get("function") or {}
                    tool_name = str(fn.get("name") or "")
                    raw_args = fn.get("arguments") or {}
                    if isinstance(raw_args, str):
                        try:
                            args = json.loads(raw_args)
                        except json.JSONDecodeError:
                            args = {}
                    else:
                        args = dict(raw_args)

                    # Only deduplicate pure web/lookup calls; stateful dev tools (compile_code, run_tests, read_file, write_file)
                    # MUST be re-executable after edits!
                    dedup_key = f"{tool_name}:{json.dumps(args, sort_keys=True)}"
                    is_dedup_candidate = tool_name in WEB_TOOLS

                    stats.tool_calls_made += 1
                    if on_tool_start:
                        on_tool_start(tool_name, args)

                    t_tool = time.monotonic()
                    if is_dedup_candidate and dedup_key in seen_readonly_calls:
                        output = (
                            f"Duplicate tool call skipped: you already called {tool_name} with these exact arguments "
                            "in this turn. Use the result already in context, refine your query, or fetch a specific URL."
                        )
                    elif tool_name not in active_allowed:
                        if tool_name in WEB_TOOLS and not self.web_enabled:
                            output = (
                                f"Tool '{tool_name}' is disabled because internet research is currently OFF (--no-web)."
                            )
                        elif tool_name in DEV_TOOLS and not self.dev_enabled:
                            output = (
                                f"Tool '{tool_name}' is disabled because sandboxed dev tools are currently OFF (--no-dev)."
                            )
                        else:
                            output = f"Unknown tool '{tool_name}'. Available tools: {', '.join(self.tool_names)}."
                    else:
                        if is_dedup_candidate:
                            seen_readonly_calls.add(dedup_key)
                        try:
                            output = await self._call_mcp_tool(tool_name, args)
                        except Exception as exc:
                            output = f"Tool '{tool_name}' execution error: {exc}"
                    tool_dt = time.monotonic() - t_tool

                    if tool_name in WEB_TOOLS:
                        for u in _extract_urls(output):
                            if u not in turn_sources:
                                turn_sources.append(u)
                            if u not in self.session_sources:
                                self.session_sources.append(u)

                    tool_events.append(
                        {
                            "tool": tool_name,
                            "arguments": args,
                            "elapsed_seconds": round(tool_dt, 2),
                            "output_chars": len(output),
                            "passed": ("PASSED (exit_code=0)" in output) if tool_name in ("compile_code", "run_tests") else None,
                        }
                    )
                    if on_tool_end:
                        on_tool_end(tool_name, args, output, tool_dt)

                    tool_msg: dict[str, Any] = {
                        "role": "tool",
                        "tool_name": tool_name,
                        "content": output,
                    }
                    if tc.get("id"):
                        tool_msg["tool_call_id"] = tc["id"]
                    self.messages.append(tool_msg)
        finally:
            if not committed:
                del self.messages[turn_start_idx:]

        stats.elapsed_seconds = time.monotonic() - t_start
        self.last_stats = stats
        self.total_prompt_tokens += stats.prompt_tokens
        self.total_eval_tokens += stats.eval_tokens

        return TurnResult(
            answer=final_answer,
            thinking="\n\n".join(all_thinking),
            tool_events=tool_events,
            sources=turn_sources,
            stats=stats,
        )
