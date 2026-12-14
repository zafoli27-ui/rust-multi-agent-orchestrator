"""Security, path-confinement, restricted_terminal, and Rust compile/test round-trip tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from qwen_web_research.agent import ResearchAgent
from qwen_web_research.dev_tools import (
    SandboxError,
    compile_code,
    get_workspace_root,
    list_directory,
    read_file,
    restricted_terminal,
    run_tests,
    write_file,
)


@pytest.mark.parametrize("bad_root", ["/", "/etc", "/usr", str(Path.home())])
def test_unsafe_workspace_root_rejected(bad_root: str) -> None:
    with pytest.raises(SandboxError):
        get_workspace_root(bad_root)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../../etc/passwd",
        "/etc/passwd",
        "~/.bashrc",
        "subdir/../../../etc/hosts",
        ".git/hooks/pre-commit",
    ],
)
def test_path_escape_blocked(tmp_path: Path, bad_path: str) -> None:
    ws = tmp_path / "sandbox"
    ws.mkdir()
    assert "Blocked by sandbox policy" in read_file(bad_path, workspace_root=ws)
    assert "Blocked by sandbox policy" in write_file(bad_path, "nope", workspace_root=ws)


def test_symlink_escape_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "sandbox"
    ws.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("SECRET", encoding="utf-8")
    link = ws / "escape_link.txt"
    link.symlink_to(outside)

    assert "Blocked by sandbox policy" in read_file("escape_link.txt", workspace_root=ws)
    assert "Blocked by sandbox policy" in write_file("escape_link.txt", "overwrite", workspace_root=ws)
    assert outside.read_text(encoding="utf-8") == "SECRET"


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "sudo ls",
        "su root",
        "bash -c 'id'",
        "sh -c whoami",
        "curl https://example.com",
        "wget https://example.com",
        "ssh user@host",
        "ls; whoami",
        "ls && id",
        "echo hi | cat",
        "echo hi > /tmp/out.txt",
        "cat /etc/passwd",
        "rm -rf /",
        "ls ../../",
        "git push origin main",
        "python3 -c 'import os; print(os.listdir(\"/\"))'",
        "/usr/bin/env",
    ],
)
def test_restricted_terminal_blocks_unsafe_commands(tmp_path: Path, bad_cmd: str) -> None:
    ws = tmp_path / "sandbox"
    ws.mkdir()
    out = restricted_terminal(bad_cmd, workspace_root=ws)
    assert "Blocked by sandbox policy" in out


def test_restricted_terminal_allows_safe_dev_commands(tmp_path: Path) -> None:
    ws = tmp_path / "sandbox"
    ws.mkdir()
    r1 = restricted_terminal("rustc --version", workspace_root=ws)
    assert "PASSED (exit_code=0)" in r1 and "rustc" in r1
    r2 = restricted_terminal("cargo --version", workspace_root=ws)
    assert "PASSED (exit_code=0)" in r2 and "cargo" in r2


def test_mcp_rust_write_fail_fix_compile_test_loop(tmp_path: Path) -> None:
    ws = tmp_path / "rust-sandbox"
    ws.mkdir()

    async def _run() -> None:
        async with ResearchAgent(web_enabled=False, dev_enabled=True, workspace=ws) as agent:
            cargo_toml = '[package]\nname = "mini_check"\nversion = "0.1.0"\nedition = "2021"\n'
            r_w1 = await agent._call_mcp_tool("write_file", {"path": "mini/Cargo.toml", "content": cargo_toml})
            assert "Wrote 'mini/Cargo.toml'" in r_w1

            # Intentionally broken Rust code first
            broken_rs = 'fn add(a: i32, b: i32) -> i32 { a + b }\nfn main() { let x: i32 = "broken"; println!("{x}"); }\n'
            await agent._call_mcp_tool("write_file", {"path": "mini/src/main.rs", "content": broken_rs})

            r_fail = await agent._call_mcp_tool("compile_code", {"path": "mini", "mode": "check"})
            assert "COMPILE VERIFICATION: FAILED" in r_fail
            assert "mismatched types" in r_fail

            # Fix the code and add unit tests
            fixed_rs = (
                "fn add(a: i32, b: i32) -> i32 { a + b }\n"
                'fn main() { println!("{}", add(2, 3)); }\n'
                "#[cfg(test)]\nmod tests {\n    use super::*;\n"
                "    #[test]\n    fn test_add() { assert_eq!(add(20, 22), 42); }\n}\n"
            )
            await agent._call_mcp_tool("write_file", {"path": "mini/src/main.rs", "content": fixed_rs})

            r_ok = await agent._call_mcp_tool("compile_code", {"path": "mini", "mode": "build"})
            assert "COMPILE VERIFICATION: PASSED (exit_code=0)" in r_ok

            r_test = await agent._call_mcp_tool("run_tests", {"path": "mini"})
            assert "TEST VERIFICATION: PASSED (exit_code=0)" in r_test
            assert "test tests::test_add ... ok" in r_test

            r_ls = await agent._call_mcp_tool("list_directory", {"path": "mini"})
            assert "Cargo.toml" in r_ls and "main.rs" in r_ls

            r_read = await agent._call_mcp_tool("read_file", {"path": "mini/src/main.rs", "start_line": 1, "end_line": 3})
            assert "1: fn add" in r_read

    asyncio.run(_run())
