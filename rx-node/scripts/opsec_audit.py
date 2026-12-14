#!/usr/bin/env python3
"""OpSec pre-commit / pre-push scanner aligned with root scripts/push_github.ps1 and GEMINI.md."""

from __future__ import annotations

import argparse
import getpass
import re
import subprocess
import sys
from pathlib import Path

RX_NODE_ROOT = Path(__file__).resolve().parents[1]

# Files allowed to contain synthetic SSRF/secret test vectors (never real credentials or user data).
SYNTHETIC_SECURITY_TEST_FILES = {
    "tests/test_security.py",
    "tests/test_dev_sandbox.py",
    "src/qwen_web_research/security.py",
    "scripts/opsec_audit.py",
    "rx-node/tests/test_security.py",
    "rx-node/tests/test_dev_sandbox.py",
    "rx-node/src/qwen_web_research/security.py",
    "rx-node/scripts/opsec_audit.py",
    "scripts/push_github.ps1",
}

ALLOWED_IPS = {
    "127.0.0.1",
    "0.0.0.0",
    "169.254.169.254",
    "8.8.8.8",
    "192.168.1.50",  # Generic doc placeholder used in root README/ARCHITECTURE
}

ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "exemple.com",
    "example.org",
    "example.net",
    "example.test",
    "users.noreply.github.com",
}

SECRET_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("private key header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("OpenAI/Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Telegram bot token", re.compile(r"\bbot[0-9]{8,}:[A-Za-z0-9_-]{25,}\b")),
    ("Telegram env token", re.compile(r"\bTELEGRAM_[A-Z_]+=[0-9]{7,}:")),
    ("AWS Access Key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("JWT token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

FORBIDDEN_PATH_RES = [
    re.compile(r"(^|/)\.env$"),
    re.compile(r"(^|/)\.env\.(?!example$)"),
    re.compile(r"contexte/profil\.md$"),
    re.compile(r"contexte/criteres\.md$"),
    re.compile(r"contexte/instructions\.md$"),
    re.compile(r"contexte/cv_master\.json$"),
    re.compile(r"\.(db|db-wal|db-shm|sqlite|sqlite3|pdf|docx)$"),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
WIN_USER_PATH_RE = re.compile(r"(?i)C:\\Users\\(?!<)[A-Za-z0-9._-]+\\")
HOME_LAN_68_RE = re.compile(r"\b192\.168\.68\.\d{1,3}\b")
PRIVATE_LAN_PREFIXES = ("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.")
DOC_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")


def _find_git_root() -> Path:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(RX_NODE_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        return Path(proc.stdout.strip())
    except Exception:
        return RX_NODE_ROOT


def _iter_files(git_root: Path, scan_all: bool) -> list[Path]:
    git_dir = git_root / ".git"
    target_root = git_root if scan_all else RX_NODE_ROOT
    rel_prefix = None if scan_all or target_root == git_root else str(target_root.relative_to(git_root))

    if git_dir.exists():
        # Include both tracked and untracked-but-not-ignored files under target_root.
        cmd = ["git", "ls-files", "--cached", "--others", "--exclude-standard"]
        if rel_prefix:
            cmd.extend(["--", rel_prefix])
        proc = subprocess.run(cmd, cwd=str(git_root), capture_output=True, text=True, check=True)
        seen: set[Path] = set()
        out: list[Path] = []
        for ln in proc.stdout.splitlines():
            if not ln.strip():
                continue
            p = git_root / ln.strip()
            if p.is_file() and p not in seen:
                seen.add(p)
                out.append(p)
        return out

    skip_dirs = {".git", ".venv", "__pycache__", ".pytest_cache", "backups", "local_runs", "target"}
    return [
        p
        for p in sorted(target_root.rglob("*"))
        if p.is_file() and not any(part in skip_dirs for part in p.relative_to(target_root).parts)
    ]


def scan_repository(*, scan_all: bool = False) -> list[str]:
    git_root = _find_git_root()
    findings: list[str] = []
    current_user = getpass.getuser().lower()
    user_path_re = re.compile(rf"(?i)/home/{re.escape(current_user)}(?:/|\b)")
    user_word_re = re.compile(rf"(?i)\b{re.escape(current_user)}\b")

    for path in _iter_files(git_root, scan_all=scan_all):
        rel = str(path.relative_to(git_root)).replace("\\", "/")

        for fpat in FORBIDDEN_PATH_RES:
            if fpat.search(rel):
                findings.append(f"{rel}: forbidden sensitive file path")

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        is_synth_sec = rel in SYNTHETIC_SECURITY_TEST_FILES

        for lineno, line in enumerate(text.splitlines(), start=1):
            if user_path_re.search(line) or (rel != "LICENSE" and len(current_user) >= 4 and user_word_re.search(line)):
                findings.append(f"{rel}:{lineno}: local username/home path reference detected")

            if WIN_USER_PATH_RE.search(line) and not is_synth_sec:
                findings.append(f"{rel}:{lineno}: concrete Windows user path detected")

            if HOME_LAN_68_RE.search(line):
                findings.append(f"{rel}:{lineno}: home LAN IP (192.168.68.x) detected")

            for ip in IPV4_RE.findall(line):
                if ip in ALLOWED_IPS or any(ip.startswith(p) for p in DOC_IP_PREFIXES):
                    continue
                if any(ip.startswith(p) for p in PRIVATE_LAN_PREFIXES):
                    if is_synth_sec and ip in ("10.0.0.1", "192.168.1.1", "172.16.0.5", "10.0.0.0", "172.16.0.0", "192.168.0.0"):
                        continue
                    findings.append(f"{rel}:{lineno}: private LAN IP detected ({ip})")

            if not is_synth_sec:
                for label, pat in SECRET_REGEXES:
                    if pat.search(line):
                        findings.append(f"{rel}:{lineno}: potential {label}")

            for m in EMAIL_RE.finditer(line):
                domain = m.group(1).lower()
                if domain not in ALLOWED_EMAIL_DOMAINS:
                    findings.append(f"{rel}:{lineno}: non-example email domain detected ({domain})")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan repository files for OpSec leaks.")
    parser.add_argument("--all", action="store_true", help="Scan entire Git repository (default: rx-node/ scope).")
    args = parser.parse_args()

    findings = scan_repository(scan_all=args.all)
    if findings:
        print("OPSEC AUDIT FAILED — sensitive items found:")
        for f in findings:
            print(f"  - {f}")
        return 1
    scope = "full repository" if args.all else "rx-node/"
    print(f"OPSEC AUDIT PASSED ({scope}) — 0 sensitive leaks detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
