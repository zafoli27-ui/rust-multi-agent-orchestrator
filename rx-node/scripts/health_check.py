#!/usr/bin/env python3
"""Reusable health check for local RX-Node services: Ollama (:11434) and SearXNG (:8888)."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any, float]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return resp.status, json.loads(raw), elapsed_ms


def _http_text(url: str, *, timeout: float = 5.0) -> tuple[int, str, float]:
    req = urllib.request.Request(url, method="GET")
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace").strip()
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 1)
        return resp.status, raw, elapsed_ms


def check_ollama(base_url: str, model: str, probe_16k: bool) -> dict[str, Any]:
    base = base_url.rstrip("/")
    report: dict[str, Any] = {"ok": False, "url": base, "model": model}
    try:
        status, data, ms = _http_json(f"{base}/api/tags", timeout=5.0)
        models = [m.get("name") for m in data.get("models", []) if m.get("name")]
        has_model = model in models
        report.update({"status": status, "tags_ms": ms, "models": models, "model_present": has_model})
        if not has_model:
            report["error"] = f"Model '{model}' not found in /api/tags"
            return report
    except Exception as exc:
        report["error"] = f"Ollama /api/tags failed: {exc}"
        return report

    if probe_16k:
        try:
            payload = {
                "model": model,
                "messages": [
                    {
                        "role": "user",
                        "content": "Reply with exactly: OK-16K-READY",
                    }
                ],
                "stream": False,
                "think": False,
                "options": {
                    "num_ctx": 16384,
                    "num_predict": 24,
                    "temperature": 0.0,
                },
            }
            status, chat_data, ms = _http_json(
                f"{base}/api/chat",
                method="POST",
                payload=payload,
                timeout=60.0,
            )
            content = (chat_data.get("message") or {}).get("content", "").strip()
            eval_count = chat_data.get("eval_count", 0)
            eval_ns = chat_data.get("eval_duration", 0) or 0
            tok_s = round(eval_count / (eval_ns / 1e9), 1) if eval_count and eval_ns else None
            report["probe_16k"] = {
                "ok": bool(content),
                "status": status,
                "ms": ms,
                "reply": content[:80],
                "eval_count": eval_count,
                "tok_s": tok_s,
            }
            if not content:
                report["error"] = "Empty response from 16k Ollama probe"
                return report
        except Exception as exc:
            report["probe_16k"] = {"ok": False, "error": str(exc)}
            report["error"] = f"Ollama 16k probe failed: {exc}"
            return report

    report["ok"] = True
    return report


def check_searxng(base_url: str, query: str) -> dict[str, Any]:
    base = base_url.rstrip("/")
    report: dict[str, Any] = {"ok": False, "url": base, "query": query}
    try:
        hz_status, hz_text, hz_ms = _http_text(f"{base}/healthz", timeout=5.0)
        report["healthz"] = {"status": hz_status, "body": hz_text, "ms": hz_ms}
    except Exception as exc:
        report["error"] = f"SearXNG /healthz failed: {exc}"
        return report

    try:
        url = f"{base}/search?q={urllib.parse.quote(query)}&format=json"
        status, data, ms = _http_json(url, timeout=20.0)
        results = data.get("results", [])
        unresponsive = data.get("unresponsive_engines", [])
        valid = [r for r in results if r.get("url") and r.get("title")]
        report.update(
            {
                "status": status,
                "search_ms": ms,
                "result_count": len(results),
                "valid_result_count": len(valid),
                "unresponsive_engines": unresponsive,
                "sample_urls": [r.get("url") for r in valid[:3]],
            }
        )
        if not valid:
            report["error"] = "SearXNG JSON returned 0 valid results"
            return report
        report["ok"] = True
        return report
    except Exception as exc:
        report["error"] = f"SearXNG JSON search failed: {exc}"
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Health check for Ollama (:11434) and SearXNG (:8888).")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--searxng-url", default="http://127.0.0.1:8888")
    parser.add_argument("--model", default="qwen4-agent:stable")
    parser.add_argument("--probe-16k", action="store_true", help="Run a short 16k-context chat probe on Ollama.")
    parser.add_argument(
        "--query",
        default='("cybersécurité" OR "SOC") ("Montréal" OR "Québec")',
        help="Test query sent to SearXNG /search?format=json.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output.")
    args = parser.parse_args()

    ollama_res = check_ollama(args.ollama_url, args.model, args.probe_16k)
    searx_res = check_searxng(args.searxng_url, args.query)
    overall_ok = bool(ollama_res.get("ok") and searx_res.get("ok"))

    summary = {
        "ok": overall_ok,
        "ollama": ollama_res,
        "searxng": searx_res,
    }

    if args.as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        ol_mark = "OK" if ollama_res["ok"] else "FAIL"
        sx_mark = "OK" if searx_res["ok"] else "FAIL"
        print(f"[Ollama {ol_mark}] {args.ollama_url} model={args.model} present={ollama_res.get('model_present')}")
        if "probe_16k" in ollama_res:
            p = ollama_res["probe_16k"]
            print(f"  16k probe: ok={p.get('ok')} ms={p.get('ms')} tok/s={p.get('tok_s')} reply={p.get('reply')!r}")
        if not ollama_res["ok"]:
            print(f"  error: {ollama_res.get('error')}")
        print(
            f"[SearXNG {sx_mark}] {args.searxng_url} healthz={searx_res.get('healthz', {}).get('body')} "
            f"results={searx_res.get('valid_result_count', 0)} ms={searx_res.get('search_ms')}"
        )
        if searx_res.get("unresponsive_engines"):
            print(f"  unresponsive_engines: {searx_res['unresponsive_engines']}")
        if not searx_res["ok"]:
            print(f"  error: {searx_res.get('error')}")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
