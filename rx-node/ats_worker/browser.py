"""Playwright multi-tab browser abstraction running visible Chromium in Xvfb (isolated profile)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)


@dataclass
class PageSnapshot:
    url: str
    title: str
    html_snippet: str
    iframe_srcs: list[str] = field(default_factory=list)
    visible_text: str = ""
    form_fields: list[dict[str, Any]] = field(default_factory=list)
    submit_selectors: list[str] = field(default_factory=list)


class BrowserTab(Protocol):
    closed: bool

    async def inspect_page(self) -> PageSnapshot: ...
    async def apply_actions(self, actions: list[dict[str, str]]) -> list[str]: ...
    async def take_screenshot(self, path: Path) -> bytes: ...
    async def bring_to_front(self) -> None: ...
    async def click_submit(self, selectors: list[str]) -> tuple[bool, str]: ...
    async def submit_otp(
        self,
        code: str,
        otp_selectors: list[str],
        submit_selectors: list[str],
    ) -> tuple[bool, str]: ...
    async def close(self) -> None: ...


class BrowserBackend(Protocol):
    async def open_tab(self, url: str) -> BrowserTab: ...
    async def shutdown(self) -> None: ...


class PlaywrightBrowserTab:
    def __init__(self, page: Any) -> None:
        self._page = page
        self.closed = False

    async def inspect_page(self) -> PageSnapshot:
        url = self._page.url
        title = await self._page.title()
        html_snippet = await self._page.evaluate(
            "() => (document.documentElement ? document.documentElement.innerHTML.slice(0, 12000) : '')"
        )
        visible_text = await self._page.evaluate(
            "() => (document.body ? document.body.innerText.slice(0, 8000) : '')"
        )
        iframe_srcs = await self._page.evaluate(
            "() => Array.from(document.querySelectorAll('iframe')).map(f => f.src || f.title || '').filter(Boolean)"
        )
        form_fields = await self._page.evaluate(
            """() => {
                const out = [];
                const els = document.querySelectorAll('input, textarea, select');
                let idx = 0;
                for (const el of els) {
                    const tag = el.tagName.toLowerCase();
                    const type = (el.getAttribute('type') || (tag === 'textarea' ? 'textarea' : tag)).toLowerCase();
                    if (type === 'hidden') continue;
                    const role = (el.getAttribute('role') || '').toLowerCase();
                    const cs = getComputedStyle(el);
                    const visible = Boolean(
                        el.offsetParent !== null &&
                        cs.visibility !== 'hidden' &&
                        cs.display !== 'none'
                    );
                    const id = el.id || '';
                    const name = el.getAttribute('name') || '';
                    const placeholder = el.getAttribute('placeholder') || '';
                    const aria_label = el.getAttribute('aria-label') || '';
                    const autocomplete = el.getAttribute('autocomplete') || '';
                    const maxlength = el.getAttribute('maxlength') || '';
                    const inputmode = el.getAttribute('inputmode') || '';
                    let label = '';
                    if (id) {
                        const lbl = document.querySelector(`label[for="${CSS.escape(id)}"]`);
                        if (lbl) label = lbl.innerText.trim();
                    }
                    if (!label && el.closest('label')) {
                        label = el.closest('label').innerText.trim();
                    }
                    let selector = '';
                    if (id) selector = `#${CSS.escape(id)}`;
                    else if (name) selector = `${tag}[name="${name.replace(/"/g, '\\"')}"]`;
                    else {
                        el.setAttribute('data-rx-idx', String(idx));
                        selector = `[data-rx-idx="${idx}"]`;
                    }
                    idx += 1;
                    out.push({ tag, type, role, visible, id, name, autocomplete, maxlength, inputmode, label: label.slice(0, 120), placeholder: placeholder.slice(0, 120), aria_label: aria_label.slice(0, 120), selector });
                }
                return out.slice(0, 50);
            }"""
        )
        submit_selectors = await self._page.evaluate(
            """() => {
                const out = [];
                const btns = document.querySelectorAll('button[type="submit"], input[type="submit"], button');
                for (const b of btns) {
                    const txt = (b.innerText || b.value || '').trim().toLowerCase();
                    const isSubmit = (b.getAttribute('type') || '').toLowerCase() === 'submit'
                        || /submit|apply|soumettre|postuler|envoyer|verify|confirm|continue|valider|confirmer|v[ée]rifier|suivant/.test(txt);
                    if (!isSubmit) continue;
                    if (b.id) out.push(`#${CSS.escape(b.id)}`);
                    else if (b.getAttribute('name')) out.push(`${b.tagName.toLowerCase()}[name="${b.getAttribute('name')}"]`);
                    else if (txt) out.push(`text=${(b.innerText || b.value).trim().slice(0, 60)}`);
                }
                return out.slice(0, 5);
            }"""
        )
        return PageSnapshot(
            url=url,
            title=title,
            html_snippet=html_snippet,
            iframe_srcs=iframe_srcs,
            visible_text=visible_text,
            form_fields=form_fields,
            submit_selectors=submit_selectors,
        )

    async def apply_actions(self, actions: list[dict[str, str]]) -> list[str]:
        """Apply fill/select/click/upload actions defensively, skipping hidden/disabled/timed-out selectors."""
        applied: list[str] = []
        for item in actions:
            selector = item.get("selector", "")
            action = (item.get("action") or "").lower()
            value = item.get("value", "")
            if not selector:
                continue
            loc = self._page.locator(selector).first
            try:
                if action == "upload" and value:
                    await loc.set_input_files(value, timeout=3000)
                    applied.append(f"upload:{selector}")
                    continue

                if action in ("fill", "select", "click"):
                    try:
                        visible = await loc.is_visible(timeout=3000)
                    except Exception as exc:
                        logger.warning("Skipping %s %s (visibility check failed: %s)", action, selector, exc)
                        applied.append(f"skipped:{action}:{selector} (visibility error)")
                        continue
                    if not visible:
                        logger.warning("Skipping %s %s (element not visible)", action, selector)
                        applied.append(f"skipped:{action}:{selector} (not visible)")
                        continue

                    try:
                        enabled = await loc.is_enabled(timeout=3000)
                    except Exception as exc:
                        logger.warning("Skipping %s %s (enabled check failed: %s)", action, selector, exc)
                        applied.append(f"skipped:{action}:{selector} (enabled error)")
                        continue
                    if not enabled:
                        logger.warning("Skipping %s %s (element disabled)", action, selector)
                        applied.append(f"skipped:{action}:{selector} (disabled)")
                        continue

                    if action == "fill":
                        await loc.fill(value, timeout=3000)
                        applied.append(f"fill:{selector}")
                    elif action == "select":
                        await loc.select_option(value, timeout=3000)
                        applied.append(f"select:{selector}")
                    elif action == "click":
                        await loc.click(timeout=3000)
                        applied.append(f"click:{selector}")
            except Exception as exc:
                short_err = str(exc).splitlines()[0][:120]
                logger.warning("Skipping %s %s (%s)", action, selector, short_err)
                applied.append(f"skipped:{action}:{selector} ({short_err})")
        return applied

    async def take_screenshot(self, path: Path) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True)
        return await self._page.screenshot(path=str(path), full_page=True)

    async def bring_to_front(self) -> None:
        await self._page.bring_to_front()

    async def click_submit(self, selectors: list[str]) -> tuple[bool, str]:
        for sel in selectors:
            try:
                loc = self._page.locator(sel).first
                await loc.click(timeout=10_000)
                await self._page.wait_for_load_state("domcontentloaded", timeout=10_000)
                txt = await self._page.evaluate(
                    "() => (document.body ? document.body.innerText.slice(0, 400) : '')"
                )
                return True, txt.strip()
            except Exception:
                continue
        return False, "No clickable submit button matched"

    async def submit_otp(
        self,
        code: str,
        otp_selectors: list[str],
        submit_selectors: list[str],
    ) -> tuple[bool, str]:
        """Inject an OTP code into the active verification input(s) without ever logging it."""
        interactive: list[Any] = []
        for sel in otp_selectors:
            try:
                loc = self._page.locator(sel).first
                if await loc.is_visible(timeout=3000) and await loc.is_enabled(timeout=3000):
                    interactive.append(loc)
            except Exception:
                continue

        if not interactive:
            return False, "No visible/enabled OTP input found on open tab"

        try:
            if len(interactive) == len(code) and len(interactive) >= 4:
                for loc, digit in zip(interactive, code, strict=True):
                    await loc.fill(digit, timeout=3000)
                last_loc = interactive[-1]
            else:
                await interactive[0].fill(code, timeout=3000)
                last_loc = interactive[0]
        except Exception as exc:
            short_err = str(exc).splitlines()[0][:120]
            return False, f"Failed to fill OTP input ({short_err})"

        clicked = False
        for sel in submit_selectors:
            try:
                btn = self._page.locator(sel).first
                if await btn.is_visible(timeout=3000) and await btn.is_enabled(timeout=3000):
                    await btn.click(timeout=3000)
                    clicked = True
                    break
            except Exception:
                continue

        if not clicked:
            fallback_labels = ("Verify", "Confirm", "Continue", "Valider", "Confirmer", "Vérifier", "Suivant")
            for lbl in fallback_labels:
                try:
                    btn = self._page.get_by_role("button", name=lbl).first
                    if await btn.is_visible(timeout=1000) and await btn.is_enabled(timeout=1000):
                        await btn.click(timeout=3000)
                        clicked = True
                        break
                except Exception:
                    continue

        if not clicked:
            try:
                await last_loc.press("Enter", timeout=3000)
            except Exception:
                pass

        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        await asyncio.sleep(0.5)
        return True, "OTP submitted"

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            await self._page.close()


class PlaywrightBrowserBackend:
    """Manages an isolated, visible persistent Chromium context inside Xvfb."""

    def __init__(
        self,
        profile_dir: Path,
        *,
        context_launcher: Callable[[], Awaitable[Any]] | None = None,
    ) -> None:
        self._profile_dir = profile_dir
        self._pw: Any = None
        self._context: Any = None
        self._context_lock = asyncio.Lock()
        self._context_launcher = context_launcher

    async def _ensure_context(self) -> Any:
        if self._context is not None:
            return self._context
        async with self._context_lock:
            if self._context is not None:
                return self._context
            if self._context_launcher is not None:
                self._context = await self._context_launcher()
                return self._context

            from playwright.async_api import async_playwright

            self._profile_dir.mkdir(parents=True, exist_ok=True)
            self._pw = await async_playwright().start()
            # Visible mode (headless=False) inside Xvfb so tabs appear live on noVNC.
            # Isolated profile dir ensures zero personal Gmail/LinkedIn sessions are present.
            self._context = await self._pw.chromium.launch_persistent_context(
                user_data_dir=str(self._profile_dir),
                headless=False,
                viewport={"width": 1366, "height": 840},
                args=[
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-dev-shm-usage",
                ],
            )
            return self._context

    async def open_tab(self, url: str) -> BrowserTab:
        ctx = await self._ensure_context()
        page = await ctx.new_page()
        await page.goto(url, wait_until="domcontentloaded", timeout=30_000)
        return PlaywrightBrowserTab(page)

    async def shutdown(self) -> None:
        async with self._context_lock:
            if self._context is not None:
                await self._context.close()
                self._context = None
            if self._pw is not None:
                await self._pw.stop()
                self._pw = None
