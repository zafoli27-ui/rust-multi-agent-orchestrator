"""Sandboxed, security-hardened development tools (filesystem, compile, test, restricted terminal)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

DEFAULT_WORKSPACE = Path.home() / ".gemini" / "antigravity" / "scratch" / "qwen-dev-workspace"

MAX_FILE_BYTES = 512 * 1024  # 512 KiB per read/write
MAX_OUTPUT_CHARS = 14000
MAX_TERMINAL_TIMEOUT = 180

IGNORED_DIRS = frozenset({".git", "target", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"})

# Strict allowlist for restricted_terminal (no shell=True, no root, no network exfil tools).
ALLOWED_COMMANDS = frozenset(
    {
        "cargo",
        "rustc",
        "rustfmt",
        "python3",
        "pytest",
        "gcc",
        "g++",
        "make",
        "go",
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "rg",
        "find",
        "mkdir",
        "cp",
        "mv",
        "rm",
        "touch",
        "pwd",
        "echo",
        "tree",
        "diff",
        "sort",
        "uniq",
        "which",
        "git",
    }
)

ALLOWED_CARGO_SUBCOMMANDS = frozenset(
    {
        "new",
        "init",
        "check",
        "build",
        "test",
        "clippy",
        "fmt",
        "run",
        "tree",
        "metadata",
        "doc",
        "clean",
        "update",
        "fetch",
        "verify-project",
        "version",
        "--version",
        "-V",
    }
)

ALLOWED_GIT_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "init", "add", "commit", "branch", "show", "--version"}
)

SHELL_META_RE = re.compile(r"[;&|`$<>]|\n|\r")
SAFE_FILTER_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
SAFE_EXTRA_ARG_RE = re.compile(r"^[A-Za-z0-9_=.,:/+-]+$")


class SandboxError(ValueError):
    """Raised when a file or terminal action attempts to escape the sandbox or violate security policy."""


def get_workspace_root(override: str | Path | None = None) -> Path:
    """Resolve and validate the dedicated sandboxed development workspace directory."""
    raw = override or os.environ.get("QWEN_DEV_WORKSPACE") or str(DEFAULT_WORKSPACE)
    root = Path(raw).expanduser().resolve()

    home = Path.home().resolve()
    forbidden = {
        Path("/"),
        Path("/etc"),
        Path("/usr"),
        Path("/var"),
        Path("/bin"),
        Path("/sbin"),
        Path("/root"),
        Path("/home"),
        home,
        home / ".ssh",
        home / ".gnupg",
        home / ".config",
    }
    if root in forbidden:
        raise SandboxError(f"Refusing unsafe workspace root '{root}'. Use a dedicated project directory.")

    root.mkdir(parents=True, exist_ok=True)
    return root


def resolve_sandbox_path(
    target_path: str,
    *,
    workspace_root: Path | None = None,
    must_exist: bool = False,
    allow_root: bool = True,
) -> Path:
    """Resolve a path strictly within the sandboxed workspace, blocking traversal and symlink escapes."""
    root = workspace_root or get_workspace_root()
    raw = (target_path or ".").strip()
    if not raw or "\x00" in raw:
        raise SandboxError("Invalid path: empty or contains null byte.")
    if raw.startswith("~"):
        raise SandboxError("Blocked home-directory expansion ('~') outside sandbox workspace.")

    candidate = Path(raw)
    combined = candidate if candidate.is_absolute() else (root / candidate)
    resolved = combined.resolve()

    if not resolved.is_relative_to(root):
        raise SandboxError(f"Blocked path escape outside sandbox workspace: '{target_path}'.")
    if not allow_root and resolved == root:
        raise SandboxError("Operation requires a file/subdirectory inside the workspace, not the workspace root itself.")

    # Block tampering with .git/hooks inside the workspace.
    rel_parts = resolved.relative_to(root).parts
    if len(rel_parts) >= 2 and rel_parts[0] == ".git" and rel_parts[1] == "hooks":
        raise SandboxError("Blocked access to .git/hooks.")

    if must_exist and not resolved.exists():
        raise SandboxError(f"Path does not exist in workspace: '{target_path}'.")

    return resolved


def _sanitized_dev_env(workspace_root: Path) -> dict[str, str]:
    """Build a minimal, credential-free subprocess environment with ~/.cargo/bin on PATH."""
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    base_path = "/usr/local/bin:/usr/bin:/bin"
    env: dict[str, str] = {
        "PATH": f"{cargo_bin}:{base_path}",
        "HOME": str(Path.home()),
        "CARGO_HOME": str(Path.home() / ".cargo"),
        "RUSTUP_HOME": str(Path.home() / ".rustup"),
        "CARGO_TERM_COLOR": "never",
        "TERM": "dumb",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "QWEN_DEV_WORKSPACE": str(workspace_root),
    }
    return env


def _truncate_output(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    head = limit // 3
    tail = limit - head - 80
    return (
        text[:head]
        + f"\n\n... [truncated {len(text) - head - tail:,} chars from middle] ...\n\n"
        + text[-tail:]
    )


def _format_cmd_result(
    label: str,
    cmd: list[str],
    rel_cwd: str,
    returncode: int,
    stdout: str,
    stderr: str,
    elapsed: float,
) -> str:
    status = "PASSED (exit_code=0)" if returncode == 0 else f"FAILED (exit_code={returncode})"
    lines = [
        f"{label}: {status}",
        f"Command: {' '.join(cmd)}",
        f"Working Dir (sandbox): {rel_cwd}",
        f"Elapsed: {elapsed:.2f}s",
    ]
    if stdout.strip():
        lines.append("\n--- STDOUT ---\n" + _truncate_output(stdout.strip(), MAX_OUTPUT_CHARS // 2))
    if stderr.strip():
        lines.append("\n--- STDERR ---\n" + _truncate_output(stderr.strip(), MAX_OUTPUT_CHARS // 2))
    if not stdout.strip() and not stderr.strip():
        lines.append("\n(no stdout/stderr output)")
    return "\n".join(lines)


def read_file(
    path: str,
    *,
    start_line: int = 1,
    end_line: int | None = None,
    workspace_root: Path | None = None,
) -> str:
    """Read a UTF-8 text file inside the sandboxed workspace with 1-based line numbers."""
    root = workspace_root or get_workspace_root()
    try:
        resolved = resolve_sandbox_path(path, workspace_root=root, must_exist=True, allow_root=False)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    if resolved.is_dir():
        return f"Error: '{path}' is a directory. Use list_directory instead."

    size = resolved.stat().st_size
    if size > MAX_FILE_BYTES:
        return f"Error: file '{path}' is {size:,} bytes (limit: {MAX_FILE_BYTES:,} bytes)."

    raw = resolved.read_bytes()
    if b"\x00" in raw[:4096]:
        return f"Error: '{path}' appears to be a binary file and cannot be read as text."

    text = raw.decode("utf-8", errors="replace")
    all_lines = text.splitlines()
    total = len(all_lines)
    s = max(1, int(start_line))
    e = total if end_line is None else min(total, max(s, int(end_line)))

    numbered = [f"{idx}: {all_lines[idx - 1]}" for idx in range(s, e + 1)]
    rel = str(resolved.relative_to(root))
    body = _truncate_output("\n".join(numbered), MAX_OUTPUT_CHARS)
    return f"File: {rel} (lines {s}-{e} of {total}, {size:,} bytes)\n\n{body}"


def write_file(
    path: str,
    content: str,
    *,
    append: bool = False,
    workspace_root: Path | None = None,
) -> str:
    """Write or append UTF-8 text to a file strictly inside the sandboxed workspace."""
    root = workspace_root or get_workspace_root()
    try:
        resolved = resolve_sandbox_path(path, workspace_root=root, must_exist=False, allow_root=False)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    if resolved.exists() and resolved.is_dir():
        return f"Error: '{path}' is an existing directory."

    # Verify the target itself is not a symlink escaping outside the sandbox.
    if resolved.is_symlink() and not resolved.resolve().is_relative_to(root):
        return f"Blocked by sandbox policy: symlink '{path}' points outside workspace."

    encoded = (content or "").encode("utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        return f"Error: content exceeds maximum file size ({MAX_FILE_BYTES:,} bytes)."

    resolved.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append else "w"
    with resolved.open(mode, encoding="utf-8") as fh:
        fh.write(content or "")

    rel = str(resolved.relative_to(root))
    line_count = len((content or "").splitlines())
    action = "Appended to" if append else "Wrote"
    return f"{action} '{rel}' ({len(encoded):,} bytes, {line_count} lines) in sandbox workspace."


def list_directory(
    path: str = ".",
    *,
    max_depth: int = 3,
    include_hidden: bool = False,
    workspace_root: Path | None = None,
) -> str:
    """List files and subdirectories inside the sandboxed workspace."""
    root = workspace_root or get_workspace_root()
    try:
        resolved = resolve_sandbox_path(path, workspace_root=root, must_exist=True, allow_root=True)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    if not resolved.is_dir():
        return f"Error: '{path}' is not a directory."

    depth_cap = max(1, min(int(max_depth), 6))
    rel_base = "." if resolved == root else str(resolved.relative_to(root))
    entries: list[str] = [f"Sandbox directory listing: {rel_base} (max_depth={depth_cap})", ""]
    count = 0
    max_entries = 250

    def walk(current: Path, depth: int, prefix: str) -> None:
        nonlocal count
        if depth > depth_cap or count >= max_entries:
            return
        try:
            children = sorted(current.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError:
            return

        for child in children:
            if count >= max_entries:
                entries.append(f"{prefix}... (listing capped at {max_entries} entries)")
                return
            name = child.name
            if not include_hidden and name.startswith("."):
                continue
            if child.is_dir() and name in IGNORED_DIRS:
                entries.append(f"{prefix}{name}/ (build/cache dir skipped)")
                count += 1
                continue
            if child.is_symlink() and not child.resolve().is_relative_to(root):
                entries.append(f"{prefix}{name} [blocked external symlink]")
                count += 1
                continue
            if child.is_dir():
                entries.append(f"{prefix}{name}/")
                count += 1
                walk(child, depth + 1, prefix + "  ")
            else:
                size = child.stat().st_size
                entries.append(f"{prefix}{name} ({size:,} bytes)")
                count += 1

    walk(resolved, 1, "")
    if count == 0:
        entries.append("(empty directory)")
    return "\n".join(entries)


def _detect_language(project_dir: Path, requested: str) -> str:
    lang = (requested or "auto").strip().lower()
    if lang != "auto":
        return lang
    if (project_dir / "Cargo.toml").exists():
        return "rust"
    if (project_dir / "go.mod").exists():
        return "go"
    if (project_dir / "pyproject.toml").exists() or any(project_dir.glob("*.py")):
        return "python"
    if (project_dir / "Makefile").exists() or any(project_dir.glob("*.c")) or any(project_dir.glob("*.cpp")):
        return "c"
    return "unknown"


def compile_code(
    path: str = ".",
    *,
    mode: str = "check",
    language: str = "auto",
    release: bool = False,
    extra_args: list[str] | None = None,
    workspace_root: Path | None = None,
) -> str:
    """Compile or type-check code inside the sandboxed workspace and return real compiler diagnostics."""
    root = workspace_root or get_workspace_root()
    try:
        target = resolve_sandbox_path(path, workspace_root=root, must_exist=True, allow_root=True)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    cwd = target if target.is_dir() else target.parent
    rel_cwd = "." if cwd == root else str(cwd.relative_to(root))
    lang = _detect_language(cwd, language)
    m = (mode or "check").strip().lower()

    sanitized_extra: list[str] = []
    for arg in extra_args or []:
        s = str(arg).strip()
        if not s or not SAFE_EXTRA_ARG_RE.match(s) or ".." in s or s.startswith("/"):
            return f"Blocked unsafe extra_arg '{arg}'."
        sanitized_extra.append(s)

    if lang == "rust":
        if m == "build":
            cmd = ["cargo", "build"]
        elif m == "clippy":
            cmd = ["cargo", "clippy", "--all-targets"]
        else:
            cmd = ["cargo", "check", "--all-targets"]
        if release and m in ("build", "check"):
            cmd.append("--release")
        cmd.extend(sanitized_extra)
    elif lang == "python":
        py_files = [str(p.relative_to(cwd)) for p in sorted(cwd.rglob("*.py")) if not any(part in IGNORED_DIRS for part in p.parts)]
        if not py_files:
            return f"No Python files found under '{rel_cwd}'."
        cmd = ["python3", "-m", "py_compile", *py_files[:50]]
    elif lang == "go":
        cmd = ["go", "build", "./...", *sanitized_extra]
    elif lang in ("c", "cpp", "c++"):
        if (cwd / "Makefile").exists():
            cmd = ["make"]
        else:
            return "For C/C++ without a Makefile, create a Makefile or use restricted_terminal with gcc/g++."
    else:
        return (
            f"Could not auto-detect project language in '{rel_cwd}'. "
            "Ensure Cargo.toml (Rust), pyproject.toml/*.py (Python), go.mod (Go), or Makefile exists, "
            "or pass language='rust'|'python'|'go'|'c'."
        )

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=_sanitized_dev_env(root),
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
    except FileNotFoundError as exc:
        return f"Compiler tool not found on PATH: {exc}"
    except subprocess.TimeoutExpired:
        return f"COMPILE VERIFICATION: FAILED (timeout after 240s running {' '.join(cmd)})"

    dt = time.monotonic() - t0
    return _format_cmd_result("COMPILE VERIFICATION", cmd, rel_cwd, proc.returncode, proc.stdout, proc.stderr, dt)


def run_tests(
    path: str = ".",
    *,
    test_filter: str | None = None,
    language: str = "auto",
    workspace_root: Path | None = None,
) -> str:
    """Run automated tests inside the sandboxed workspace and return verified test results."""
    root = workspace_root or get_workspace_root()
    try:
        target = resolve_sandbox_path(path, workspace_root=root, must_exist=True, allow_root=True)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    cwd = target if target.is_dir() else target.parent
    rel_cwd = "." if cwd == root else str(cwd.relative_to(root))
    lang = _detect_language(cwd, language)

    if test_filter:
        if not SAFE_FILTER_RE.match(test_filter.strip()):
            return f"Blocked invalid test_filter '{test_filter}'."

    if lang == "rust":
        cmd = ["cargo", "test"]
        if test_filter:
            cmd.append(test_filter.strip())
    elif lang == "python":
        cmd = ["python3", "-m", "pytest", "-v"]
        if test_filter:
            cmd.extend(["-k", test_filter.strip()])
    elif lang == "go":
        cmd = ["go", "test", "-v", "./..."]
        if test_filter:
            cmd.extend(["-run", test_filter.strip()])
    else:
        return f"Could not auto-detect test runner in '{rel_cwd}'. Specify language='rust'|'python'|'go'."

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=_sanitized_dev_env(root),
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
    except FileNotFoundError as exc:
        return f"Test runner not found: {exc}"
    except subprocess.TimeoutExpired:
        return f"TEST VERIFICATION: FAILED (timeout after 240s running {' '.join(cmd)})"

    dt = time.monotonic() - t0
    return _format_cmd_result("TEST VERIFICATION", cmd, rel_cwd, proc.returncode, proc.stdout, proc.stderr, dt)


def _validate_terminal_command(command: str, cwd: Path, root: Path) -> list[str]:
    raw = (command or "").strip()
    if not raw or len(raw) > 1000:
        raise SandboxError("Command is empty or exceeds 1000-character limit.")
    if SHELL_META_RE.search(raw):
        raise SandboxError(
            "Blocked shell metacharacters (;, &, |, `, $, <, >, newlines). "
            "Run a single direct command without shell chaining or redirection."
        )

    try:
        tokens = shlex.split(raw)
    except ValueError as exc:
        raise SandboxError(f"Malformed command syntax: {exc}") from exc
    if not tokens:
        raise SandboxError("Empty command.")

    exe = tokens[0]
    if "/" in exe or "\\" in exe:
        raise SandboxError(f"Blocked path-qualified executable '{exe}'. Use a bare allowlisted command name.")
    if exe not in ALLOWED_COMMANDS:
        raise SandboxError(
            f"Command '{exe}' is not permitted in restricted_terminal. "
            f"Allowed commands: {', '.join(sorted(ALLOWED_COMMANDS))}."
        )

    if exe == "cargo":
        if len(tokens) < 2 or tokens[1] not in ALLOWED_CARGO_SUBCOMMANDS:
            raise SandboxError(
                f"Cargo subcommand not allowed. Permitted: {', '.join(sorted(ALLOWED_CARGO_SUBCOMMANDS))}."
            )
    elif exe == "git":
        if len(tokens) < 2 or tokens[1] not in ALLOWED_GIT_SUBCOMMANDS:
            raise SandboxError(
                f"Git subcommand not allowed (local-only). Permitted: {', '.join(sorted(ALLOWED_GIT_SUBCOMMANDS))}."
            )
    elif exe == "python3":
        # Block arbitrary inline code executing os/subprocess escapes via -c? Allow -m py_compile/pytest/unittest or workspace .py scripts.
        if len(tokens) >= 2 and tokens[1] == "-c":
            raise SandboxError("Blocked 'python3 -c' in restricted_terminal; write a file inside the workspace instead.")

    # Validate every non-flag token to prevent referencing paths outside the sandbox workspace.
    for tok in tokens[1:]:
        if tok.startswith("~"):
            raise SandboxError(f"Blocked home path expansion in argument '{tok}'.")
        if tok.startswith("/"):
            # Only permit absolute paths that stay strictly inside the workspace.
            if not Path(tok).resolve().is_relative_to(root):
                raise SandboxError(f"Blocked absolute path outside sandbox workspace: '{tok}'.")
        elif ".." in Path(tok).parts:
            candidate = (cwd / tok).resolve()
            if not candidate.is_relative_to(root):
                raise SandboxError(f"Blocked relative path traversal outside sandbox workspace: '{tok}'.")

    return tokens


def restricted_terminal(
    command: str,
    *,
    working_dir: str = ".",
    timeout_seconds: int = 60,
    workspace_root: Path | None = None,
) -> str:
    """Execute a single allowlisted non-root development command strictly inside the sandboxed workspace."""
    root = workspace_root or get_workspace_root()
    try:
        cwd = resolve_sandbox_path(working_dir, workspace_root=root, must_exist=True, allow_root=True)
        if not cwd.is_dir():
            raise SandboxError(f"working_dir '{working_dir}' is not a directory.")
        tokens = _validate_terminal_command(command, cwd, root)
    except SandboxError as exc:
        return f"Blocked by sandbox policy: {exc}"

    timeout = max(5, min(int(timeout_seconds), MAX_TERMINAL_TIMEOUT))
    rel_cwd = "." if cwd == root else str(cwd.relative_to(root))

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            tokens,
            cwd=str(cwd),
            env=_sanitized_dev_env(root),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except FileNotFoundError as exc:
        return f"Command executable not found: {exc}"
    except subprocess.TimeoutExpired:
        return f"TERMINAL COMMAND: FAILED (timeout after {timeout}s running {' '.join(tokens)})"

    dt = time.monotonic() - t0
    return _format_cmd_result("TERMINAL COMMAND", tokens, rel_cwd, proc.returncode, proc.stdout, proc.stderr, dt)
