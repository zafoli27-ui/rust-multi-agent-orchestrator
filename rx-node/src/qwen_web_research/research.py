"""Core web research, documentation fetching, GitHub, cybersecurity, and registry verification tools."""

from __future__ import annotations

import base64
import json
import os
import re
import time
import warnings
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlparse

warnings.filterwarnings("ignore", message="SOCKS support in urllib3")

import html2text
import httpx
import trafilatura
from bs4 import BeautifulSoup
from ddgs import DDGS

from .security import (
    SecurityError,
    check_query_privacy,
    strip_hidden_html,
    validate_public_url,
    wrap_untrusted_content,
)

USER_AGENT = "qwen-web-research/0.1 (+local-ollama-mcp; technical-research)"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB raw download cap
MAX_REDIRECTS = 5
DEFAULT_TIMEOUT = httpx.Timeout(connect=8.0, read=15.0, write=10.0, pool=8.0)

ALLOWED_CONTENT_TYPES = (
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/markdown",
    "application/json",
    "application/xml",
    "text/xml",
)

AUTHORITATIVE_DOMAINS = (
    "docs.python.org",
    "peps.python.org",
    "pypi.org",
    "doc.rust-lang.org",
    "docs.rs",
    "crates.io",
    "rust-lang.org",
    "developer.mozilla.org",
    "rocm.docs.amd.com",
    "gpuopen.com",
    "github.com",
    "raw.githubusercontent.com",
    "nvd.nist.gov",
    "cisa.gov",
    "cve.org",
    "osv.dev",
    "rfc-editor.org",
    "man7.org",
    "kernel.org",
    "ubuntu.com",
    "help.ubuntu.com",
    "manpages.ubuntu.com",
    "fastapi.tiangolo.com",
    "pytorch.org",
    "ollama.com",
    "go.dev",
    "pkg.go.dev",
    "nodejs.org",
    "npmjs.com",
    "modelcontextprotocol.io",
    "spec.modelcontextprotocol.io",
    "owasp.org",
    "arxiv.org",
    "wikipedia.org",
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PKG_NAME_RE = re.compile(r"^[A-Za-z0-9@_./-]+$")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE_PATH = Path.home() / ".cache" / "qwen-web-research" / "cisa_kev.json"
KEV_CACHE_TTL_SECONDS = 3600


def _is_authoritative(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host.startswith("docs.") or host.endswith(".readthedocs.io") or host.endswith(".gov") or host.endswith(".edu"):
        return True
    return any(host == d or host.endswith("." + d) for d in AUTHORITATIVE_DOMAINS)


def _safe_http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
) -> tuple[str, int, str, bytes]:
    """Perform an SSRF-safe GET request, validating every redirect hop against public IPs."""
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        req_headers.update(headers)

    current_url = url
    with httpx.Client(follow_redirects=False, timeout=timeout, http2=True) as client:
        for _ in range(MAX_REDIRECTS + 1):
            validate_public_url(current_url)
            with client.stream("GET", current_url, headers=req_headers) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        raise RuntimeError(f"HTTP {resp.status_code} redirect missing Location header.")
                    current_url = urljoin(current_url, location)
                    continue

                content_type = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes(chunk_size=16384):
                    total += len(chunk)
                    if total > max_bytes:
                        chunks.append(chunk[: max(0, max_bytes - (total - len(chunk)))])
                        break
                    chunks.append(chunk)
                return current_url, resp.status_code, content_type, b"".join(chunks)

    raise SecurityError(f"Too many redirects (>{MAX_REDIRECTS}) while fetching URL.")


def _safe_http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: httpx.Timeout = DEFAULT_TIMEOUT,
) -> tuple[int, dict[str, Any]]:
    validate_public_url(url)
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if headers:
        req_headers.update(headers)
    with httpx.Client(follow_redirects=False, timeout=timeout, http2=True) as client:
        resp = client.post(url, json=payload, headers=req_headers)
        data = resp.json() if resp.content else {}
        return resp.status_code, data


def _searxng_search(
    searxng_url: str,
    query: str,
    max_results: int,
    topic: str,
    time_range: str | None,
) -> list[dict[str, str]]:
    """Optional local SearXNG integration when SEARXNG_URL is configured."""
    base = searxng_url.rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SecurityError("SEARXNG_URL must point to localhost (127.0.0.1 / ::1) for privacy.")

    params: dict[str, str] = {"q": query, "format": "json", "language": "en"}
    if topic == "news":
        params["categories"] = "news"
    if time_range in ("d", "w", "m", "y"):
        params["time_range"] = {"d": "day", "w": "week", "m": "month", "y": "year"}[time_range]

    with httpx.Client(timeout=httpx.Timeout(10.0)) as client:
        resp = client.get(f"{base}/search", params=params, headers={"User-Agent": USER_AGENT})
        resp.raise_for_status()
        raw = resp.json()

    out: list[dict[str, str]] = []
    for item in raw.get("results", [])[:max_results]:
        href = item.get("url") or ""
        if not href:
            continue
        out.append(
            {
                "title": str(item.get("title") or "").strip(),
                "url": href,
                "snippet": str(item.get("content") or "").strip(),
                "date": str(item.get("publishedDate") or "").strip(),
            }
        )
    return out


def web_search(
    query: str,
    max_results: int = 6,
    topic: str = "general",
    time_range: str | None = None,
    site: str | None = None,
) -> str:
    """Search the web using free multi-engine metasearch (optional local SearXNG or ddgs)."""
    clean_query = (query or "").strip()
    if not clean_query:
        return "Error: search query cannot be empty."

    check_query_privacy(clean_query)
    if site:
        clean_site = site.strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
        check_query_privacy(clean_site)
        if clean_site and f"site:{clean_site}" not in clean_query.lower():
            clean_query = f"site:{clean_site} {clean_query}"

    limit = max(1, min(int(max_results), 10))
    norm_topic = "news" if (topic or "").lower() == "news" else "general"
    norm_time = time_range.lower() if time_range and time_range.lower() in ("d", "w", "m", "y") else None

    results: list[dict[str, str]] = []
    backend_used = "ddgs"
    errors: list[str] = []

    searxng_url = os.environ.get("SEARXNG_URL", "").strip()
    if searxng_url:
        try:
            results = _searxng_search(searxng_url, clean_query, limit, norm_topic, norm_time)
            backend_used = "searxng"
        except Exception as exc:
            errors.append(f"SearXNG fallback: {exc}")

    if not results:
        try:
            fetch_n = min(limit + 4, 14)
            ddgs = DDGS(timeout=12)
            if norm_topic == "news":
                raw = ddgs.news(clean_query, max_results=fetch_n, timelimit=norm_time)
                for item in raw or []:
                    href = str(item.get("url") or item.get("href") or "").strip()
                    if href:
                        results.append(
                            {
                                "title": str(item.get("title") or "").strip(),
                                "url": href,
                                "snippet": str(item.get("body") or "").strip(),
                                "date": str(item.get("date") or "").strip(),
                            }
                        )
            else:
                raw = ddgs.text(clean_query, max_results=fetch_n, timelimit=norm_time)
                # If a long/quoted query returned nothing, retry once with a simplified keyword query.
                if not raw and (len(clean_query.split()) > 6 or '"' in clean_query):
                    simplified = " ".join(clean_query.replace('"', "").split()[:6])
                    raw = ddgs.text(simplified, max_results=fetch_n, timelimit=norm_time)
                for item in raw or []:
                    href = str(item.get("href") or item.get("url") or "").strip()
                    if href:
                        results.append(
                            {
                                "title": str(item.get("title") or "").strip(),
                                "url": href,
                                "snippet": str(item.get("body") or "").strip(),
                                "date": "",
                            }
                        )
        except Exception as exc:
            errors.append(f"ddgs error: {exc}")

    if not results:
        err_note = f" ({'; '.join(errors)})" if errors else ""
        return f"No web results found for query: {clean_query!r}{err_note}."

    # Deduplicate by normalized URL and gently prioritize authoritative technical sources.
    seen: set[str] = set()
    deduped: list[tuple[int, int, dict[str, str]]] = []
    for idx, item in enumerate(results):
        u = item["url"].rstrip("/")
        if not u.startswith(("http://", "https://")) or u in seen:
            continue
        seen.add(u)
        auth_rank = 0 if _is_authoritative(u) else 1
        deduped.append((auth_rank, idx, item))

    deduped.sort(key=lambda t: (t[0], t[1]))
    selected = deduped[:limit]

    lines = [f"Search query: {clean_query}", f"Backend: {backend_used} | Results: {len(selected)}", ""]
    for i, (auth_rank, _, item) in enumerate(selected, start=1):
        host = urlparse(item["url"]).hostname or ""
        badge = " [official/authoritative]" if auth_rank == 0 else ""
        date_str = f" | Date: {item['date']}" if item.get("date") else ""
        lines.append(f"{i}. {item['title']}{badge}")
        lines.append(f"   URL: {item['url']} (domain: {host}{date_str})")
        if item.get("snippet"):
            lines.append(f"   Snippet: {item['snippet'][:400]}")
        lines.append("")

    return wrap_untrusted_content("web_search", f"query:{clean_query}", "\n".join(lines))


def _html_to_markdown(soup_fragment: BeautifulSoup) -> str:
    converter = html2text.HTML2Text()
    converter.ignore_links = False
    converter.ignore_images = True
    converter.ignore_emphasis = False
    converter.body_width = 0
    converter.mark_code = True
    text = converter.handle(str(soup_fragment))
    # Convert html2text [code]...[/code] markers to standard Markdown fences.
    text = text.replace("[code]", "```").replace("[/code]", "```")
    return text.strip()


def _extract_focused_sections(markdown_text: str, focus_query: str, max_chars: int) -> str:
    """Select the title/intro plus Markdown sections most relevant to focus_query."""
    terms = [t for t in re.findall(r"[A-Za-z0-9_.-]{2,}", focus_query.lower()) if t not in {"the", "and", "for", "with", "how", "what"}]
    if not terms:
        return markdown_text[:max_chars]

    # Split on markdown headings (# to ####)
    sections = re.split(r"(?m)(?=^#{1,4}\s+)", markdown_text)
    if len(sections) <= 1:
        # Fallback: score paragraphs
        paras = [p.strip() for p in markdown_text.split("\n\n") if p.strip()]
        scored_p = []
        for idx, p in enumerate(paras):
            pl = p.lower()
            score = sum(pl.count(t) for t in terms)
            if idx == 0:
                score += 2
            scored_p.append((score, idx, p))
        top_p = sorted(scored_p, key=lambda x: (-x[0], x[1]))
        chosen: list[tuple[int, str]] = []
        total = 0
        for score, idx, p in top_p:
            if score == 0 and total > max_chars // 2:
                continue
            if total + len(p) + 2 > max_chars:
                continue
            chosen.append((idx, p))
            total += len(p) + 2
        chosen.sort(key=lambda x: x[0])
        return "\n\n".join(p for _, p in chosen)

    intro = sections[0].strip()
    scored: list[tuple[int, int, str]] = []
    for idx, sec in enumerate(sections[1:], start=1):
        sl = sec.lower()
        heading_line = sec.splitlines()[0].lower() if sec.splitlines() else ""
        score = sum(sl.count(t) for t in terms) + 3 * sum(heading_line.count(t) for t in terms)
        scored.append((score, idx, sec.strip()))

    ranked = sorted(scored, key=lambda x: (-x[0], x[1]))
    kept: list[tuple[int, str]] = []
    used = 0
    if intro:
        intro_clip = intro[: min(1500, max_chars // 4)]
        kept.append((0, intro_clip))
        used += len(intro_clip) + 4

    for score, idx, sec in ranked:
        if score == 0 and used > max_chars // 2:
            continue
        remaining = max_chars - used
        if remaining < 300:
            break
        clip = sec[:remaining]
        kept.append((idx, clip))
        used += len(clip) + 4

    kept.sort(key=lambda x: x[0])
    return "\n\n".join(sec for _, sec in kept)


def fetch_webpage(url: str, max_chars: int = 12000, focus_query: str | None = None) -> str:
    """Fetch a public webpage or documentation page safely and extract clean Markdown text."""
    limit = max(1000, min(int(max_chars), 24000))
    try:
        final_url, status, content_type, raw_bytes = _safe_http_get(url)
    except SecurityError as exc:
        return f"Blocked by security policy: {exc}"
    except Exception as exc:
        return f"Failed to fetch URL '{url}': {exc}"

    if status >= 400:
        return f"HTTP {status} error while fetching '{final_url}'."

    if content_type and not any(content_type.startswith(ct) for ct in ALLOWED_CONTENT_TYPES):
        return f"Unsupported content type '{content_type}' at '{final_url}'. Only text/HTML/JSON/Markdown pages are readable."

    text_raw = raw_bytes.decode("utf-8", errors="replace")

    if content_type in ("text/plain", "text/markdown", "application/json", "application/xml", "text/xml"):
        extracted = text_raw
        title = urlparse(final_url).path.rsplit("/", 1)[-1] or final_url
    else:
        soup = strip_hidden_html(text_raw)
        title = (soup.title.get_text(" ", strip=True) if soup.title else "").strip()

        # Tier 1: Locate technical docs main container and preserve code blocks/tables via html2text.
        main_node = (
            soup.select_one("main")
            or soup.select_one("article")
            or soup.select_one('[role="main"]')
            or soup.select_one(".markdown-body")
            or soup.select_one(".md-content")
            or soup.select_one(".document")
            or soup.select_one("#content")
        )
        md_main = ""
        if main_node is not None:
            for chrome in main_node.select("nav, footer, aside, .sidebar, .headerlink, .edit-page, .breadcrumb"):
                chrome.decompose()
            md_main = _html_to_markdown(main_node)

        # Tier 2: Trafilatura article/page extraction on sanitized HTML.
        traf_text = (
            trafilatura.extract(
                str(soup),
                include_formatting=True,
                include_tables=True,
                include_links=False,
                include_comments=False,
            )
            or ""
        ).strip()

        # Prefer main_node markdown for docs pages (keeps code fences & API signatures better),
        # unless trafilatura produced substantially cleaner content.
        if md_main and (len(md_main) >= 250 and ("```" in md_main or len(md_main) >= len(traf_text) * 0.7)):
            extracted = md_main
        elif traf_text:
            extracted = traf_text
        else:
            extracted = _html_to_markdown(soup.body or soup)

        if len(extracted.strip()) < 120 and len(text_raw) > 5000:
            extracted += (
                "\n\n[Note: Extracted text is very short. This page may require client-side JavaScript rendering. "
                "Try an alternative official documentation page, GitHub repository README/docs, or package registry.]"
            )

    total_len = len(extracted)
    truncated = False
    if total_len > limit:
        truncated = True
        if focus_query:
            extracted = _extract_focused_sections(extracted, focus_query, limit)
        else:
            cut = extracted[:limit]
            last_break = cut.rfind("\n\n")
            if last_break > limit * 0.7:
                cut = cut[:last_break]
            extracted = cut

    meta = [f"Title: {title}" if title else f"URL: {final_url}", f"Final URL: {final_url}"]
    if truncated:
        hint = f" (focused on '{focus_query}')" if focus_query else " (pass focus_query='<topic>' to extract a specific section)"
        meta.append(f"Length: showing {len(extracted)} of {total_len} chars{hint}")

    body = "\n".join(meta) + "\n\n" + extracted
    return wrap_untrusted_content("webpage", final_url, body)


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def github_search(action: str, query_or_repo: str, max_results: int = 6) -> str:
    """Query GitHub REST API for repositories, issues/PRs, releases, READMEs, or specific files."""
    act = (action or "").strip().lower()
    target = (query_or_repo or "").strip()
    if not target:
        return "Error: query_or_repo cannot be empty."

    check_query_privacy(target)
    limit = max(1, min(int(max_results), 10))
    headers = _github_headers()

    try:
        if act == "repos":
            url = f"https://api.github.com/search/repositories?q={quote(target)}&sort=stars&order=desc&per_page={limit}"
            _, status, _, body = _safe_http_get(url, headers=headers)
            if status != 200:
                return f"GitHub API error (HTTP {status}) searching repos for '{target}'."
            data = json.loads(body.decode("utf-8", errors="replace"))
            items = data.get("items", [])
            if not items:
                return f"No GitHub repositories found for '{target}'."
            lines = [f"GitHub repository search: {target}", ""]
            for i, repo in enumerate(items, 1):
                lines.append(
                    f"{i}. {repo.get('full_name')} (★ {repo.get('stargazers_count', 0)}, lang: {repo.get('language') or 'n/a'}, updated: {str(repo.get('updated_at', ''))[:10]})"
                )
                lines.append(f"   URL: {repo.get('html_url')}")
                if repo.get("description"):
                    lines.append(f"   Description: {repo['description'][:300]}")
                lines.append("")
            return wrap_untrusted_content("github_repos", url, "\n".join(lines))

        if act == "issues":
            url = f"https://api.github.com/search/issues?q={quote(target)}&sort=updated&order=desc&per_page={limit}"
            _, status, _, body = _safe_http_get(url, headers=headers)
            if status != 200:
                return f"GitHub API error (HTTP {status}) searching issues for '{target}'."
            data = json.loads(body.decode("utf-8", errors="replace"))
            items = data.get("items", [])
            if not items:
                return f"No GitHub issues/PRs found for '{target}'."
            lines = [f"GitHub issues/PRs search: {target}", ""]
            for i, issue in enumerate(items, 1):
                kind = "PR" if "pull_request" in issue else "Issue"
                labels = ", ".join(lbl.get("name", "") for lbl in issue.get("labels", [])[:5])
                lines.append(
                    f"{i}. [{kind} | {issue.get('state')}] {issue.get('title')} (updated: {str(issue.get('updated_at', ''))[:10]})"
                )
                lines.append(f"   URL: {issue.get('html_url')}" + (f" | Labels: {labels}" if labels else ""))
                snippet = (issue.get("body") or "").strip().replace("\n", " ")[:320]
                if snippet:
                    lines.append(f"   Excerpt: {snippet}")
                lines.append("")
            return wrap_untrusted_content("github_issues", url, "\n".join(lines))

        if act == "releases":
            repo = target.removeprefix("https://github.com/").strip("/")
            if not REPO_RE.match(repo):
                return "Error: for action='releases', query_or_repo must be 'owner/repo' (e.g., 'ollama/ollama')."
            url = f"https://api.github.com/repos/{repo}/releases?per_page={limit}"
            _, status, _, body = _safe_http_get(url, headers=headers)
            if status != 200:
                return f"GitHub API error (HTTP {status}) fetching releases for '{repo}'."
            items = json.loads(body.decode("utf-8", errors="replace"))
            if not items:
                return f"No GitHub releases found for '{repo}'."
            lines = [f"Latest GitHub releases for {repo}:", ""]
            for rel in items:
                tag = rel.get("tag_name") or rel.get("name")
                pub = str(rel.get("published_at") or "")[:10]
                pre = " [prerelease]" if rel.get("prerelease") else ""
                lines.append(f"## {tag}{pre} (published {pub})")
                lines.append(f"URL: {rel.get('html_url')}")
                notes = (rel.get("body") or "").strip()
                if notes:
                    lines.append(notes[:1600])
                lines.append("")
            return wrap_untrusted_content("github_releases", f"https://github.com/{repo}/releases", "\n".join(lines))

        if act == "readme":
            repo = target.removeprefix("https://github.com/").strip("/")
            if not REPO_RE.match(repo):
                return "Error: for action='readme', query_or_repo must be 'owner/repo'."
            url = f"https://api.github.com/repos/{repo}/readme"
            _, status, _, body = _safe_http_get(url, headers=headers)
            if status != 200:
                return f"GitHub API error (HTTP {status}) fetching README for '{repo}'."
            data = json.loads(body.decode("utf-8", errors="replace"))
            encoded = data.get("content") or ""
            decoded = base64.b64decode(encoded).decode("utf-8", errors="replace") if encoded else ""
            html_url = data.get("html_url") or f"https://github.com/{repo}"
            return wrap_untrusted_content("github_readme", html_url, decoded[:14000])

        if act == "file":
            if ":" not in target:
                return "Error: for action='file', query_or_repo must be 'owner/repo:path/to/file'."
            repo, filepath = target.split(":", 1)
            repo = repo.removeprefix("https://github.com/").strip("/")
            filepath = filepath.lstrip("/")
            if not REPO_RE.match(repo) or ".." in filepath or not filepath:
                return "Error: invalid 'owner/repo:path/to/file' specification."
            url = f"https://api.github.com/repos/{repo}/contents/{quote(filepath, safe='/')}"
            _, status, _, body = _safe_http_get(url, headers=headers)
            if status != 200:
                return f"GitHub API error (HTTP {status}) fetching '{repo}:{filepath}'."
            data = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(data, list):
                listing = "\n".join(f"- [{entry.get('type')}] {entry.get('path')}" for entry in data[:50])
                return wrap_untrusted_content("github_dir", f"https://github.com/{repo}/tree/HEAD/{filepath}", listing)
            encoded = data.get("content") or ""
            decoded = base64.b64decode(encoded).decode("utf-8", errors="replace") if encoded else ""
            html_url = data.get("html_url") or f"https://github.com/{repo}/blob/HEAD/{filepath}"
            return wrap_untrusted_content("github_file", html_url, decoded[:14000])

        return "Error: unsupported action. Use one of: 'repos', 'issues', 'releases', 'readme', 'file'."
    except SecurityError as exc:
        return f"Blocked by security policy: {exc}"
    except Exception as exc:
        return f"GitHub lookup failed: {exc}"


def _load_cisa_kev() -> dict[str, Any]:
    """Fetch and cache the official CISA Known Exploited Vulnerabilities JSON catalog (1h TTL)."""
    try:
        if KEV_CACHE_PATH.exists():
            age = time.time() - KEV_CACHE_PATH.stat().st_mtime
            if age < KEV_CACHE_TTL_SECONDS:
                return json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        pass

    _, status, _, body = _safe_http_get(KEV_URL, max_bytes=8 * 1024 * 1024)
    if status != 200:
        raise RuntimeError(f"CISA KEV HTTP {status}")
    data = json.loads(body.decode("utf-8", errors="replace"))
    try:
        KEV_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        KEV_CACHE_PATH.write_bytes(body)
    except Exception:
        pass
    return data


def _format_nvd_cve(cve_obj: dict[str, Any]) -> str:
    cid = cve_obj.get("id", "unknown")
    published = str(cve_obj.get("published") or "")[:10]
    modified = str(cve_obj.get("lastModified") or "")[:10]
    status = cve_obj.get("vulnStatus", "")
    desc = ""
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break

    cvss_summary = "N/A"
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            cvss = arr[0].get("cvssData", {})
            score = cvss.get("baseScore")
            sev = cvss.get("baseSeverity") or arr[0].get("baseSeverity") or ""
            vec = cvss.get("vectorString") or ""
            cvss_summary = f"{score} ({sev}) {vec}".strip()
            break

    refs = [r.get("url") for r in cve_obj.get("references", [])[:5] if r.get("url")]
    lines = [
        f"### {cid} (Status: {status} | Published: {published} | Modified: {modified})",
        f"URL: https://nvd.nist.gov/vuln/detail/{cid}",
        f"CVSS: {cvss_summary}",
        f"Description: {desc[:900]}",
    ]
    if refs:
        lines.append("References:")
        for r in refs:
            lines.append(f"  - {r}")
    return "\n".join(lines)


def security_lookup(query: str, source: str = "auto", max_results: int = 6) -> str:
    """Lookup authoritative cybersecurity data: CVEs (NVD + OSV + CISA KEV), package vulns (OSV.dev), or KEV catalog."""
    q = (query or "").strip()
    if not q:
        return "Error: query cannot be empty."
    check_query_privacy(q)
    limit = max(1, min(int(max_results), 10))
    src = (source or "auto").strip().lower()

    sections: list[str] = []

    # 1) Direct CVE ID lookup (NVD + OSV + CISA KEV check)
    cve_match = CVE_RE.search(q)
    if cve_match and src in ("auto", "cve", "nvd", "osv", "kev"):
        cve_id = cve_match.group(0).upper()
        try:
            nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
            _, status, _, body = _safe_http_get(nvd_url)
            if status == 200:
                data = json.loads(body.decode("utf-8", errors="replace"))
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    sections.append(_format_nvd_cve(vulns[0].get("cve", {})))
        except Exception as exc:
            sections.append(f"NVD lookup warning: {exc}")

        try:
            osv_url = f"https://api.osv.dev/v1/vulns/{cve_id}"
            _, status, _, body = _safe_http_get(osv_url)
            if status == 200:
                osv = json.loads(body.decode("utf-8", errors="replace"))
                affected_lines = []
                for aff in osv.get("affected", [])[:6]:
                    pkg = aff.get("package", {})
                    fixed = [
                        ev.get("fixed")
                        for rng in aff.get("ranges", [])
                        for ev in rng.get("events", [])
                        if ev.get("fixed")
                    ]
                    affected_lines.append(
                        f"- {pkg.get('ecosystem')}:{pkg.get('name')} (fixed: {', '.join(fixed) or 'see advisory'})"
                    )
                if affected_lines or osv.get("summary"):
                    sections.append(
                        f"OSV Advisory (https://osv.dev/vulnerability/{osv.get('id', cve_id)}):\n"
                        f"Summary: {osv.get('summary', '')}\n"
                        + ("\n".join(affected_lines))
                    )
        except Exception:
            pass

        try:
            kev = _load_cisa_kev()
            for entry in kev.get("vulnerabilities", []):
                if entry.get("cveID", "").upper() == cve_id:
                    sections.append(
                        f"CISA KEV STATUS: ACTIVELY EXPLOITED\n"
                        f"Vendor/Product: {entry.get('vendorProject')} / {entry.get('product')}\n"
                        f"Date Added: {entry.get('dateAdded')} | Due Date: {entry.get('dueDate')}\n"
                        f"Required Action: {entry.get('requiredAction')}\n"
                        f"Ransomware Use: {entry.get('knownRansomwareCampaignUse')}\n"
                        f"Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    )
                    break
        except Exception:
            pass

        if sections:
            return wrap_untrusted_content("security_cve", f"https://nvd.nist.gov/vuln/detail/{cve_id}", "\n\n".join(sections))

    # 2) Ecosystem package lookup via OSV.dev (e.g., "PyPI:requests", "crates.io:openssl@0.10.55")
    if ":" in q and " " not in q and src in ("auto", "osv", "package"):
        eco_raw, pkg_part = q.split(":", 1)
        eco_map = {
            "pypi": "PyPI",
            "python": "PyPI",
            "npm": "npm",
            "crates": "crates.io",
            "crates.io": "crates.io",
            "rust": "crates.io",
            "cargo": "crates.io",
            "go": "Go",
            "golang": "Go",
            "ubuntu": "Ubuntu",
            "debian": "Debian",
            "maven": "Maven",
        }
        ecosystem = eco_map.get(eco_raw.lower(), eco_raw)
        version = None
        pkg_name = pkg_part
        if "@" in pkg_part and not pkg_part.startswith("@"):
            pkg_name, version = pkg_part.rsplit("@", 1)
        elif pkg_part.startswith("@") and pkg_part.count("@") == 2:
            pkg_name, version = pkg_part.rsplit("@", 1)

        payload: dict[str, Any] = {"package": {"name": pkg_name, "ecosystem": ecosystem}}
        if version:
            payload["version"] = version
        try:
            status, data = _safe_http_post_json("https://api.osv.dev/v1/query", payload)
            if status == 200:
                vulns = data.get("vulns", [])
                if not vulns:
                    return f"OSV.dev reports 0 known vulnerabilities for {ecosystem}:{pkg_name}" + (f"@{version}" if version else "") + " (https://osv.dev)."
                # Sort newest modified first
                vulns.sort(key=lambda v: str(v.get("modified") or ""), reverse=True)
                lines = [
                    f"OSV.dev vulnerabilities for {ecosystem}:{pkg_name}" + (f"@{version}" if version else ""),
                    f"Total found: {len(vulns)} (showing up to {limit} most recently updated)",
                    "",
                ]
                for v in vulns[:limit]:
                    vid = v.get("id", "")
                    aliases = ", ".join(v.get("aliases", [])[:3])
                    fixed = [
                        ev.get("fixed")
                        for aff in v.get("affected", [])
                        for rng in aff.get("ranges", [])
                        for ev in rng.get("events", [])
                        if ev.get("fixed")
                    ]
                    lines.append(f"- {vid}" + (f" ({aliases})" if aliases else "") + f" | modified: {str(v.get('modified',''))[:10]}")
                    lines.append(f"  URL: https://osv.dev/vulnerability/{vid}")
                    if v.get("summary"):
                        lines.append(f"  Summary: {v['summary'][:300]}")
                    if fixed:
                        lines.append(f"  Fixed versions: {', '.join(dict.fromkeys(fixed))}")
                return wrap_untrusted_content("security_osv", "https://osv.dev", "\n".join(lines))
        except Exception as exc:
            sections.append(f"OSV.dev error: {exc}")

    # 3) CISA KEV catalog search (recent or keyword)
    if src in ("auto", "kev"):
        try:
            kev = _load_cisa_kev()
            entries = kev.get("vulnerabilities", [])
            ql = q.lower()
            if ql in ("recent", "latest", "kev", "cisa kev"):
                matches = sorted(entries, key=lambda e: e.get("dateAdded", ""), reverse=True)[:limit]
            else:
                tokens = [t for t in re.findall(r"[a-z0-9._-]+", ql) if len(t) >= 2]
                matches = []
                for e in entries:
                    hay = " ".join(
                        str(e.get(k, ""))
                        for k in ("cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription")
                    ).lower()
                    if all(t in hay for t in tokens):
                        matches.append(e)
                matches.sort(key=lambda e: e.get("dateAdded", ""), reverse=True)
                matches = matches[:limit]

            if matches:
                lines = [
                    f"CISA Known Exploited Vulnerabilities (catalog version: {kev.get('catalogVersion')}, released: {str(kev.get('dateReleased',''))[:10]}):",
                    "Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    "",
                ]
                for e in matches:
                    lines.append(
                        f"- {e.get('cveID')} | {e.get('vendorProject')} {e.get('product')} | Added: {e.get('dateAdded')}"
                    )
                    lines.append(f"  Name: {e.get('vulnerabilityName')}")
                    lines.append(f"  Details: {str(e.get('shortDescription',''))[:300]}")
                    lines.append(f"  Action: {e.get('requiredAction')}")
                sections.append("\n".join(lines))
        except Exception as exc:
            if src == "kev":
                return f"CISA KEV lookup failed: {exc}"

    # 4) NVD keyword search when requested or when KEV had no matches
    if src in ("nvd", "cve") or (src == "auto" and not sections):
        try:
            nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote(q)}&resultsPerPage={limit}"
            _, status, _, body = _safe_http_get(nvd_url)
            if status == 200:
                data = json.loads(body.decode("utf-8", errors="replace"))
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    # Prefer newest first
                    vulns.sort(key=lambda v: str(v.get("cve", {}).get("published", "")), reverse=True)
                    nvd_blocks = [_format_nvd_cve(v.get("cve", {})) for v in vulns[:limit]]
                    sections.append("NVD Keyword Results:\n\n" + "\n\n".join(nvd_blocks))
        except Exception as exc:
            sections.append(f"NVD keyword warning: {exc}")

    if sections:
        return wrap_untrusted_content("security_lookup", f"query:{q}", "\n\n".join(sections))

    # Fallback: targeted authoritative security web search
    return web_search(f"{q} CVE advisory", max_results=limit, topic="general")


def verify_package(ecosystem: str, package_name: str) -> str:
    """Verify exact latest software version, release date, and official documentation URLs from package registries."""
    eco = (ecosystem or "").strip().lower()
    pkg = (package_name or "").strip()
    if not pkg or not PKG_NAME_RE.match(pkg):
        return f"Error: invalid package name '{pkg}'."
    check_query_privacy(pkg)

    try:
        if eco in ("pypi", "python"):
            url = f"https://pypi.org/pypi/{quote(pkg, safe='')}/json"
            _, status, _, body = _safe_http_get(url)
            if status != 200:
                return f"PyPI lookup failed for '{pkg}' (HTTP {status})."
            data = json.loads(body.decode("utf-8", errors="replace"))
            info = data.get("info", {})
            version = info.get("version", "unknown")
            files = data.get("releases", {}).get(version, [])
            rel_date = str(files[0].get("upload_time_iso_8601", ""))[:10] if files else "unknown"
            proj_urls = info.get("project_urls") or {}
            lines = [
                f"Ecosystem: PyPI | Package: {info.get('name', pkg)}",
                f"Latest Version: {version} (released: {rel_date})",
                f"Requires Python: {info.get('requires_python') or 'unspecified'}",
                f"Summary: {info.get('summary') or ''}",
                f"PyPI URL: https://pypi.org/project/{info.get('name', pkg)}/",
            ]
            if info.get("home_page"):
                lines.append(f"Homepage: {info['home_page']}")
            for k, v in list(proj_urls.items())[:8]:
                lines.append(f"Link ({k}): {v}")
            return wrap_untrusted_content("registry_pypi", f"https://pypi.org/project/{pkg}/", "\n".join(lines))

        if eco in ("crates", "crates.io", "rust", "cargo"):
            url = f"https://crates.io/api/v1/crates/{quote(pkg, safe='')}"
            _, status, _, body = _safe_http_get(url)
            if status != 200:
                return f"crates.io lookup failed for '{pkg}' (HTTP {status})."
            data = json.loads(body.decode("utf-8", errors="replace"))
            crate = data.get("crate", {})
            latest_ver = crate.get("max_stable_version") or crate.get("newest_version") or "unknown"
            crate_name = crate.get("name", pkg)
            docs_url = crate.get("documentation") or f"https://docs.rs/{crate_name}"
            lines = [
                f"Ecosystem: crates.io (Rust) | Crate: {crate_name}",
                f"Latest Stable Version: {latest_ver} (newest: {crate.get('newest_version')})",
                f"Updated: {str(crate.get('updated_at', ''))[:10]}",
                f"Description: {crate.get('description') or ''}",
                f"crates.io URL: https://crates.io/crates/{crate_name}",
                f"Docs.rs URL: {docs_url}",
            ]
            if crate.get("repository"):
                lines.append(f"Repository: {crate['repository']}")
            if crate.get("homepage"):
                lines.append(f"Homepage: {crate['homepage']}")
            return wrap_untrusted_content("registry_crates", f"https://crates.io/crates/{pkg}", "\n".join(lines))

        if eco in ("npm", "node", "js", "javascript", "ts"):
            url = f"https://registry.npmjs.org/{quote(pkg, safe='@/')}/latest"
            _, status, _, body = _safe_http_get(url)
            if status != 200:
                return f"npm lookup failed for '{pkg}' (HTTP {status})."
            data = json.loads(body.decode("utf-8", errors="replace"))
            repo = data.get("repository")
            repo_url = repo.get("url") if isinstance(repo, dict) else (repo or "")
            lines = [
                f"Ecosystem: npm | Package: {data.get('name', pkg)}",
                f"Latest Version: {data.get('version', 'unknown')}",
                f"Description: {data.get('description') or ''}",
                f"npm URL: https://www.npmjs.com/package/{data.get('name', pkg)}",
            ]
            if data.get("homepage"):
                lines.append(f"Homepage: {data['homepage']}")
            if repo_url:
                lines.append(f"Repository: {repo_url}")
            return wrap_untrusted_content("registry_npm", f"https://www.npmjs.com/package/{pkg}", "\n".join(lines))

        if eco in ("go", "golang"):
            url = f"https://proxy.golang.org/{quote(pkg, safe='/')}/@latest"
            _, status, _, body = _safe_http_get(url)
            if status != 200:
                return f"Go proxy lookup failed for '{pkg}' (HTTP {status})."
            data = json.loads(body.decode("utf-8", errors="replace"))
            lines = [
                f"Ecosystem: Go | Module: {pkg}",
                f"Latest Version: {data.get('Version', 'unknown')} (time: {str(data.get('Time', ''))[:10]})",
                f"Official Docs: https://pkg.go.dev/{pkg}",
            ]
            return wrap_untrusted_content("registry_go", f"https://pkg.go.dev/{pkg}", "\n".join(lines))

        if eco == "github":
            return github_search("releases", pkg, max_results=3)

        return "Error: unsupported ecosystem. Use one of: 'pypi', 'crates', 'npm', 'go', 'github'."
    except SecurityError as exc:
        return f"Blocked by security policy: {exc}"
    except Exception as exc:
        return f"Package verification failed: {exc}"
