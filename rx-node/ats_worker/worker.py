"""Non-blocking multi-tab ATS Worker HTTP API (Starlette/ASGI) for RX-Node.

Workflow guarantees:
- Authenticated via RX_WORKER_TOKEN (Authorization: Bearer ... or X-Worker-Token: ...).
- Uses an isolated persistent visible Chromium context inside Xvfb/noVNC.
- On CAPTCHA / anti-bot / human-only gate: leaves that tab OPEN in place, marks the job
  `needs_human_captcha`, sends "Wake up, we need help!" notification with company, URL,
  and noVNC link, and immediately frees the worker to open a new tab for the next job.
- Never submits an application until explicit POST /jobs/{job_id}/submit approval.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hmac
import os
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .browser import BrowserBackend, BrowserTab, PlaywrightBrowserBackend
from .captcha import (
    OtpDetection,
    detect_captcha_signals,
    detect_otp_screen,
    detect_unresolvable_gate,
)
from .llm_mapper import detect_generic_search_portal, plan_form_actions

try:
    from qwen_web_research.security import SecurityError, validate_public_url
except ImportError:  # pragma: no cover
    class SecurityError(ValueError):
        pass

    def validate_public_url(url: str) -> Any:
        if not url.startswith(("https://", "http://")):
            raise SecurityError("Only http/https URLs allowed")
        return url


JOB_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
OTP_CODE_RE = re.compile(r"^\d{4,8}$")
MAX_CV_BYTES = 10 * 1024 * 1024  # 10 MiB cap


class JobStatus(str, Enum):
    QUEUED = "queued"
    FILLING = "filling"
    NEEDS_HUMAN_CAPTCHA = "needs_human_captcha"
    NEEDS_OTP = "needs_otp"
    AWAITING_SUBMIT_APPROVAL = "awaiting_submit_approval"
    SUBMITTED = "submitted"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ConflictError(RuntimeError):
    """Raised when a job state transition is disallowed."""


class NotFoundError(KeyError):
    """Raised when a job_id is unknown."""


class BadRequestError(ValueError):
    """Raised when an enqueue request payload is invalid."""


def _load_dotenv_into_dict(path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not path.is_file():
        return vals
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


@dataclass
class WorkerConfig:
    worker_token: str = ""
    host: str = "0.0.0.0"
    port: int = 8890
    novnc_port: int = 6080
    novnc_public_host: str = "192.168.1.50"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen4-agent:stable"
    profile_dir: Path = Path(__file__).resolve().parent / "chromium-profile"
    storage_dir: Path = Path(__file__).resolve().parent / "artifacts"
    max_concurrent_fills: int = 2
    rog_callback_url: str = ""
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    use_llm: bool = True
    validate_urls: bool = True

    @property
    def novnc_url(self) -> str:
        return f"http://{self.novnc_public_host}:{self.novnc_port}/vnc.html"

    @classmethod
    def from_env(cls) -> WorkerConfig:
        base_dir = Path(__file__).resolve().parent
        file_env = _load_dotenv_into_dict(base_dir / ".env")

        def get(name: str, default: str = "") -> str:
            return os.environ.get(name, file_env.get(name, default)).strip()

        profile_raw = get("ATS_PROFILE_DIR", str(base_dir / "chromium-profile"))
        storage_raw = get("ATS_STORAGE_DIR", str(base_dir / "artifacts"))
        profile_dir = Path(profile_raw) if Path(profile_raw).is_absolute() else (base_dir / profile_raw)
        storage_dir = Path(storage_raw) if Path(storage_raw).is_absolute() else (base_dir / storage_raw)

        return cls(
            worker_token=get("RX_WORKER_TOKEN"),
            host=get("ATS_WORKER_HOST", "0.0.0.0"),
            port=int(get("ATS_WORKER_PORT", "8890")),
            novnc_port=int(get("NOVNC_PORT", "6080")),
            novnc_public_host=get("NOVNC_PUBLIC_HOST", "192.168.1.50"),
            ollama_url=get("OLLAMA_URL", "http://127.0.0.1:11434"),
            ollama_model=get("OLLAMA_MODEL", "qwen4-agent:stable"),
            profile_dir=profile_dir,
            storage_dir=storage_dir,
            max_concurrent_fills=max(1, min(6, int(get("ATS_MAX_CONCURRENT_FILLS", "2")))),
            rog_callback_url=get("ROG_CALLBACK_URL"),
            telegram_bot_token=get("TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=get("TELEGRAM_CHAT_ID"),
        )


@dataclass
class ATSJob:
    job_id: str
    company: str
    role: str
    careers_url: str
    lang: str
    candidate_email: str
    profile_data: dict[str, Any]
    cv_path: Path | None = None
    cv_filename: str = ""
    status: JobStatus = JobStatus.QUEUED
    tab_open: bool = False
    captcha_reason: str = ""
    captcha_signals: list[str] = field(default_factory=list)
    otp_requested_at: float | None = None
    otp_domain_hint: str = ""
    otp_selectors: list[str] = field(default_factory=list)
    otp_submit_selectors: list[str] = field(default_factory=list)
    applied_actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    submit_selectors: list[str] = field(default_factory=list)
    screenshot_path: Path | None = None
    confirmation_text: str = ""
    error: str = ""
    novnc_url: str = ""
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "company": self.company,
            "role": self.role,
            "careers_url": self.careers_url,
            "lang": self.lang,
            "candidate_email": self.candidate_email,
            "status": self.status.value,
            "tab_open": self.tab_open,
            "captcha_reason": self.captcha_reason,
            "captcha_signals": self.captcha_signals,
            "otp_requested_at": self.otp_requested_at,
            "otp_domain_hint": self.otp_domain_hint,
            "applied_actions": self.applied_actions,
            "warnings": self.warnings,
            "has_screenshot": bool(self.screenshot_path and self.screenshot_path.is_file()),
            "screenshot_url": f"/jobs/{self.job_id}/screenshot" if self.screenshot_path else None,
            "novnc_url": self.novnc_url,
            "confirmation_text": self.confirmation_text,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


NotifyFn = Callable[[dict[str, Any]], Awaitable[None]]


def _sanitize_pdf_filename(raw_name: str, job_id: str) -> str:
    base = Path(raw_name or f"{job_id}.pdf").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if not cleaned.lower().endswith(".pdf"):
        cleaned = f"{cleaned}.pdf"
    if not cleaned or cleaned in (".pdf", "..pdf"):
        cleaned = f"{job_id}.pdf"
    return cleaned


class ATSWorkerManager:
    """Async multi-tab queue processor with non-blocking CAPTCHA pause/resume."""

    def __init__(
        self,
        config: WorkerConfig,
        *,
        browser: BrowserBackend | None = None,
        notifier: NotifyFn | None = None,
    ) -> None:
        self.config = config
        self.browser: BrowserBackend = browser or PlaywrightBrowserBackend(config.profile_dir)
        self._notifier = notifier
        self.jobs: dict[str, ATSJob] = {}
        self._open_tabs: dict[str, BrowserTab] = {}
        self._queue: asyncio.Queue[str] = asyncio.Queue()
        self._workers: list[asyncio.Task[None]] = []
        self._running = False
        self.uploads_dir = config.storage_dir / "uploads"
        self.screenshots_dir = config.storage_dir / "screenshots"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        for i in range(self.config.max_concurrent_fills):
            task = asyncio.create_task(self._worker_loop(), name=f"ats-worker-{i}")
            self._workers.append(task)

    async def stop(self) -> None:
        self._running = False
        for task in self._workers:
            task.cancel()
        for task in self._workers:
            try:
                await task
            except asyncio.CancelledError:
                pass
        self._workers.clear()
        for job_id, tab in list(self._open_tabs.items()):
            try:
                await tab.close()
            except Exception:
                pass
            if job_id in self.jobs:
                self.jobs[job_id].tab_open = False
        self._open_tabs.clear()
        await self.browser.shutdown()

    async def _worker_loop(self) -> None:
        while self._running:
            job_id = await self._queue.get()
            try:
                job = self.jobs.get(job_id)
                if job is not None and job.status == JobStatus.QUEUED:
                    await self._process_job(job)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                job = self.jobs.get(job_id)
                if job is not None and job.status not in (JobStatus.CANCELLED, JobStatus.SUBMITTED):
                    job.status = JobStatus.FAILED
                    job.error = str(exc)
                    job.updated_at = time.time()
            finally:
                self._queue.task_done()

    async def enqueue_job(self, payload: dict[str, Any]) -> ATSJob:
        job_id = str(payload.get("job_id") or "").strip()
        if not JOB_ID_RE.match(job_id):
            raise BadRequestError("job_id must match ^[A-Za-z0-9._-]{1,64}$")

        existing = self.jobs.get(job_id)
        if existing and existing.status not in (JobStatus.CANCELLED, JobStatus.FAILED, JobStatus.SUBMITTED):
            raise ConflictError(f"job_id '{job_id}' is already active (status={existing.status.value})")

        company = str(payload.get("company") or "").strip()
        role = str(payload.get("role") or "").strip()
        careers_url = str(payload.get("careers_url") or "").strip()
        lang = str(payload.get("lang") or "fr").strip().lower()
        candidate_email = str(payload.get("candidate_email") or "").strip()
        profile_data = payload.get("profile_data") or {}

        if not company or not role or not careers_url:
            raise BadRequestError("company, role, and careers_url are required")
        if lang not in ("fr", "en"):
            raise BadRequestError("lang must be 'fr' or 'en'")
        if not EMAIL_RE.match(candidate_email):
            raise BadRequestError("candidate_email must be a valid email address")
        if not isinstance(profile_data, dict):
            raise BadRequestError("profile_data must be a JSON object")

        if self.config.validate_urls:
            try:
                validate_public_url(careers_url)
            except SecurityError as exc:
                raise BadRequestError(str(exc)) from exc
        elif not careers_url.startswith(("https://", "http://")):
            raise BadRequestError("careers_url must use http or https")

        cv_path: Path | None = None
        cv_filename = ""
        cv_b64 = payload.get("cv_base64")
        raw_cv_path = payload.get("cv_path")
        if cv_b64:
            try:
                pdf_bytes = base64.b64decode(str(cv_b64), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise BadRequestError("Invalid cv_base64 encoding") from exc
            if len(pdf_bytes) > MAX_CV_BYTES:
                raise BadRequestError("CV PDF exceeds 10 MiB limit")
            cv_filename = _sanitize_pdf_filename(str(payload.get("cv_filename") or ""), job_id)
            cv_path = self.uploads_dir / f"{job_id}_{cv_filename}"
            cv_path.write_bytes(pdf_bytes)
        elif raw_cv_path:
            cand = Path(str(raw_cv_path)).resolve()
            if not cand.is_file() or cand.suffix.lower() != ".pdf":
                raise BadRequestError("cv_path must reference an existing PDF file")
            cv_path = cand
            cv_filename = cand.name

        job = ATSJob(
            job_id=job_id,
            company=company,
            role=role,
            careers_url=careers_url,
            lang=lang,
            candidate_email=candidate_email,
            profile_data=profile_data,
            cv_path=cv_path,
            cv_filename=cv_filename,
            status=JobStatus.QUEUED,
            novnc_url=self.config.novnc_url,
        )
        self.jobs[job_id] = job
        await self._queue.put(job_id)
        return job

    async def _send_notification(self, event_payload: dict[str, Any]) -> None:
        if self._notifier is not None:
            await self._notifier(event_payload)
            return

        async with httpx.AsyncClient(timeout=10.0) as client:
            if self.config.rog_callback_url:
                try:
                    await client.post(self.config.rog_callback_url, json=event_payload)
                except Exception:
                    pass

            if self.config.telegram_bot_token and self.config.telegram_chat_id:
                try:
                    tg_url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}/sendMessage"
                    text = (
                        f"{event_payload.get('message', 'ATS Worker alert')}\n"
                        f"Company: {event_payload.get('company')}\n"
                        f"Role: {event_payload.get('role')}\n"
                        f"URL: {event_payload.get('careers_url')}\n"
                        f"noVNC: {event_payload.get('novnc_url')}"
                    )
                    await client.post(
                        tg_url,
                        json={"chat_id": self.config.telegram_chat_id, "text": text},
                    )
                except Exception:
                    pass

    async def _pause_for_human(self, job: ATSJob, tab: BrowserTab, reason: str, signals: list[str]) -> None:
        """Keep the tab OPEN in Xvfb, mark needs_human_captcha, notify immediately, and return."""
        self._open_tabs[job.job_id] = tab
        job.tab_open = True
        job.status = JobStatus.NEEDS_HUMAN_CAPTCHA
        job.captcha_reason = reason
        job.captcha_signals = signals
        job.novnc_url = self.config.novnc_url
        job.updated_at = time.time()

        shot_path = self.screenshots_dir / f"{job.job_id}_captcha.png"
        try:
            await tab.take_screenshot(shot_path)
            job.screenshot_path = shot_path
        except Exception:
            pass

        await self._send_notification(
            {
                "event": "needs_human_captcha",
                "message": "Wake up, we need help!",
                "job_id": job.job_id,
                "company": job.company,
                "role": job.role,
                "careers_url": job.careers_url,
                "reason": reason,
                "signals": signals,
                "novnc_url": job.novnc_url,
            }
        )

    async def _pause_for_otp(self, job: ATSJob, tab: BrowserTab, otp: OtpDetection) -> None:
        """Keep the tab OPEN in Xvfb, mark needs_otp, notify immediately, and free the worker."""
        self._open_tabs[job.job_id] = tab
        job.tab_open = True
        job.status = JobStatus.NEEDS_OTP
        job.otp_requested_at = time.time()
        job.otp_domain_hint = otp.domain_hint
        job.otp_selectors = list(otp.otp_selectors)
        job.otp_submit_selectors = list(otp.submit_selectors)
        job.novnc_url = self.config.novnc_url
        job.updated_at = time.time()

        shot_path = self.screenshots_dir / f"{job.job_id}_otp.png"
        try:
            await tab.take_screenshot(shot_path)
            job.screenshot_path = shot_path
        except Exception:
            pass

        await self._send_notification(
            {
                "event": "needs_otp",
                "message": "Email verification code (OTP) required.",
                "job_id": job.job_id,
                "company": job.company,
                "role": job.role,
                "careers_url": job.careers_url,
                "otp_domain_hint": job.otp_domain_hint,
                "otp_requested_at": job.otp_requested_at,
                "novnc_url": job.novnc_url,
            }
        )

    async def _process_job(self, job: ATSJob, *, existing_tab: BrowserTab | None = None) -> None:
        job.status = JobStatus.FILLING
        job.error = ""
        job.warnings = []
        job.updated_at = time.time()

        if existing_tab is not None:
            tab = existing_tab
            await tab.bring_to_front()
        else:
            tab = await self.browser.open_tab(job.careers_url)
            self._open_tabs[job.job_id] = tab
            job.tab_open = True

        snapshot = await tab.inspect_page()
        cap = detect_captcha_signals(
            url=snapshot.url,
            html_snippet=snapshot.html_snippet,
            iframe_srcs=snapshot.iframe_srcs,
            visible_text=snapshot.visible_text,
        )
        if cap.detected:
            await self._pause_for_human(job, tab, cap.reason, cap.matched_signals)
            return

        otp = detect_otp_screen(
            url=snapshot.url,
            html_snippet=snapshot.html_snippet,
            visible_text=snapshot.visible_text,
            form_fields=snapshot.form_fields,
            submit_selectors=snapshot.submit_selectors,
        )
        if otp.detected:
            await self._pause_for_otp(job, tab, otp)
            return

        gate_reason = detect_unresolvable_gate(
            visible_text=snapshot.visible_text,
            form_fields=snapshot.form_fields,
        )
        if gate_reason:
            await self._pause_for_human(job, tab, gate_reason, ["unresolvable-gate"])
            return

        portal_reason = detect_generic_search_portal(snapshot.form_fields, snapshot.visible_text)
        if portal_reason:
            shot_path = self.screenshots_dir / f"{job.job_id}_portal_error.png"
            try:
                await tab.take_screenshot(shot_path)
                job.screenshot_path = shot_path
            except Exception:
                pass
            try:
                await tab.close()
            except Exception:
                pass
            self._open_tabs.pop(job.job_id, None)
            job.tab_open = False
            job.status = JobStatus.FAILED
            job.error = portal_reason
            job.updated_at = time.time()
            return

        actions = await plan_form_actions(
            ollama_url=self.config.ollama_url,
            ollama_model=self.config.ollama_model,
            company=job.company,
            role=job.role,
            lang=job.lang,
            careers_url=snapshot.url,
            candidate_email=job.candidate_email,
            profile_data=job.profile_data,
            cv_path=job.cv_path,
            form_fields=snapshot.form_fields,
            visible_text=snapshot.visible_text,
            use_llm=self.config.use_llm,
        )
        applied = await tab.apply_actions(actions)
        job.applied_actions = applied
        job.warnings = [a for a in applied if a.startswith("skipped:")]
        job.submit_selectors = snapshot.submit_selectors

        real_applied = [a for a in applied if not a.startswith("skipped:")]
        if not real_applied:
            shot_path = self.screenshots_dir / f"{job.job_id}_no_fields.png"
            try:
                await tab.take_screenshot(shot_path)
                job.screenshot_path = shot_path
            except Exception:
                pass
            try:
                await tab.close()
            except Exception:
                pass
            self._open_tabs.pop(job.job_id, None)
            job.tab_open = False
            job.status = JobStatus.FAILED
            job.error = "Aucun champ de candidature visible/éditable n'a pu être rempli."
            job.updated_at = time.time()
            return

        # Re-check for CAPTCHA or OTP that may appear dynamically after filling fields.
        post_snapshot = await tab.inspect_page()
        post_cap = detect_captcha_signals(
            url=post_snapshot.url,
            html_snippet=post_snapshot.html_snippet,
            iframe_srcs=post_snapshot.iframe_srcs,
            visible_text=post_snapshot.visible_text,
        )
        if post_cap.detected:
            await self._pause_for_human(job, tab, post_cap.reason, post_cap.matched_signals)
            return

        post_otp = detect_otp_screen(
            url=post_snapshot.url,
            html_snippet=post_snapshot.html_snippet,
            visible_text=post_snapshot.visible_text,
            form_fields=post_snapshot.form_fields,
            submit_selectors=post_snapshot.submit_selectors,
        )
        if post_otp.detected:
            await self._pause_for_otp(job, tab, post_otp)
            return

        # Stop on review page with PNG screenshot — never submit automatically.
        review_shot = self.screenshots_dir / f"{job.job_id}_review.png"
        await tab.take_screenshot(review_shot)
        job.screenshot_path = review_shot
        job.captcha_reason = ""
        job.captcha_signals = []
        job.otp_selectors = []
        job.otp_submit_selectors = []
        job.status = JobStatus.AWAITING_SUBMIT_APPROVAL
        job.updated_at = time.time()

        await self._send_notification(
            {
                "event": "awaiting_submit_approval",
                "message": "Application filled and awaiting approval.",
                "job_id": job.job_id,
                "company": job.company,
                "role": job.role,
                "careers_url": job.careers_url,
                "screenshot_url": f"/jobs/{job.job_id}/screenshot",
                "novnc_url": job.novnc_url,
            }
        )

    async def resume_job(self, job_id: str) -> ATSJob:
        job = self.jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Unknown job_id '{job_id}'")
        if job.status != JobStatus.NEEDS_HUMAN_CAPTCHA:
            raise ConflictError(f"Job '{job_id}' cannot be resumed from status '{job.status.value}'")
        tab = self._open_tabs.get(job_id)
        if tab is None or tab.closed:
            raise ConflictError(f"Open tab for job '{job_id}' is no longer available")

        await tab.bring_to_front()
        snapshot = await tab.inspect_page()
        cap = detect_captcha_signals(
            url=snapshot.url,
            html_snippet=snapshot.html_snippet,
            iframe_srcs=snapshot.iframe_srcs,
            visible_text=snapshot.visible_text,
        )
        if cap.detected:
            job.captcha_reason = cap.reason
            job.captcha_signals = cap.matched_signals
            job.updated_at = time.time()
            raise ConflictError(f"CAPTCHA still detected on tab for '{job_id}': {cap.reason}")

        await self._process_job(job, existing_tab=tab)
        return job

    async def submit_otp_job(self, job_id: str, raw_code: str) -> ATSJob:
        job = self.jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Unknown job_id '{job_id}'")
        code = str(raw_code or "").strip()
        if not OTP_CODE_RE.match(code):
            raise BadRequestError("OTP code must be 4 to 8 digits")
        if job.status != JobStatus.NEEDS_OTP:
            raise ConflictError(f"Job '{job_id}' cannot accept OTP from status '{job.status.value}'")
        tab = self._open_tabs.get(job_id)
        if tab is None or tab.closed:
            raise ConflictError(f"Open tab for job '{job_id}' is no longer available")

        await tab.bring_to_front()
        ok, detail = await tab.submit_otp(code, job.otp_selectors, job.otp_submit_selectors)
        if not ok:
            raise ConflictError(f"OTP submission failed: {detail}")

        job.otp_selectors = []
        job.otp_submit_selectors = []
        await self._process_job(job, existing_tab=tab)
        return job

    async def submit_job(self, job_id: str) -> ATSJob:
        job = self.jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Unknown job_id '{job_id}'")
        if job.status != JobStatus.AWAITING_SUBMIT_APPROVAL:
            raise ConflictError(
                f"Submission blocked: job '{job_id}' is in status '{job.status.value}' (requires awaiting_submit_approval)"
            )
        tab = self._open_tabs.get(job_id)
        if tab is None or tab.closed:
            raise ConflictError(f"Open tab for job '{job_id}' is no longer available")

        clicked, confirmation = await tab.click_submit(job.submit_selectors)
        if not clicked:
            job.status = JobStatus.FAILED
            job.error = confirmation
            job.updated_at = time.time()
            raise ConflictError(f"Submit click failed: {confirmation}")

        submitted_shot = self.screenshots_dir / f"{job.job_id}_submitted.png"
        try:
            await tab.take_screenshot(submitted_shot)
            job.screenshot_path = submitted_shot
        except Exception:
            pass

        job.confirmation_text = confirmation
        job.status = JobStatus.SUBMITTED
        job.updated_at = time.time()
        await tab.close()
        self._open_tabs.pop(job_id, None)
        job.tab_open = False
        return job

    async def cancel_job(self, job_id: str) -> ATSJob:
        job = self.jobs.get(job_id)
        if job is None:
            raise NotFoundError(f"Unknown job_id '{job_id}'")
        tab = self._open_tabs.pop(job_id, None)
        if tab is not None:
            try:
                await tab.close()
            except Exception:
                pass
        job.tab_open = False
        job.status = JobStatus.CANCELLED
        job.updated_at = time.time()
        if job.cv_path and self.uploads_dir in job.cv_path.parents and job.cv_path.is_file():
            try:
                job.cv_path.unlink()
            except OSError:
                pass
        return job

    def status_summary(self) -> dict[str, Any]:
        items = [j.to_dict() for j in self.jobs.values()]
        counts: dict[str, int] = {}
        for j in self.jobs.values():
            counts[j.status.value] = counts.get(j.status.value, 0) + 1
        return {
            "open_tabs": len(self._open_tabs),
            "counts": counts,
            "novnc_url": self.config.novnc_url,
            "jobs": items,
        }


def _check_auth(request: Request, expected_token: str) -> Response | None:
    if not expected_token or expected_token == "REPLACE_WITH_LOCAL_RANDOM_TOKEN":
        return JSONResponse(
            {"error": "Worker token is not configured on server (RX_WORKER_TOKEN)"},
            status_code=503,
        )
    auth_header = request.headers.get("authorization", "")
    presented = ""
    if auth_header.lower().startswith("bearer "):
        presented = auth_header[7:].strip()
    if not presented:
        presented = request.headers.get("x-worker-token", "").strip()
    if not presented or not hmac.compare_digest(presented, expected_token):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return None


def create_app(manager: ATSWorkerManager | None = None, config: WorkerConfig | None = None) -> Starlette:
    cfg = config or (manager.config if manager is not None else WorkerConfig.from_env())
    mgr = manager or ATSWorkerManager(cfg)

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        await mgr.start()
        try:
            yield
        finally:
            await mgr.stop()

    async def health(_request: Request) -> Response:
        return JSONResponse(
            {
                "ok": True,
                "open_tabs": len(mgr._open_tabs),
                "job_count": len(mgr.jobs),
                "model": mgr.config.ollama_model,
            }
        )

    async def enqueue(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        try:
            payload = await request.json()
            job = await mgr.enqueue_job(payload)
            return JSONResponse(job.to_dict(), status_code=202)
        except BadRequestError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except ConflictError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        except Exception as exc:
            return JSONResponse({"error": f"Invalid request: {exc}"}, status_code=400)

    async def status(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        return JSONResponse(mgr.status_summary())

    async def screenshot(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        job_id = request.path_params["job_id"]
        job = mgr.jobs.get(job_id)
        if job is None or job.screenshot_path is None or not job.screenshot_path.is_file():
            return JSONResponse({"error": "Screenshot not found"}, status_code=404)
        return FileResponse(str(job.screenshot_path), media_type="image/png")

    async def resume(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        job_id = request.path_params["job_id"]
        try:
            job = await mgr.resume_job(job_id)
            return JSONResponse(job.to_dict())
        except NotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except ConflictError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)

    async def otp(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        job_id = request.path_params["job_id"]
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "JSON body must be an object"}, status_code=400)
        try:
            job = await mgr.submit_otp_job(job_id, payload.get("code", ""))
            return JSONResponse(job.to_dict())
        except BadRequestError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except NotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except ConflictError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)

    async def submit(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        job_id = request.path_params["job_id"]
        try:
            job = await mgr.submit_job(job_id)
            return JSONResponse(job.to_dict())
        except NotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except ConflictError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)

    async def cancel(request: Request) -> Response:
        if (err := _check_auth(request, mgr.config.worker_token)) is not None:
            return err
        job_id = request.path_params["job_id"]
        try:
            job = await mgr.cancel_job(job_id)
            return JSONResponse(job.to_dict())
        except NotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

    routes = [
        Route("/health", health, methods=["GET"]),
        Route("/jobs/enqueue", enqueue, methods=["POST"]),
        Route("/jobs/status", status, methods=["GET"]),
        Route("/jobs/{job_id}/screenshot", screenshot, methods=["GET"]),
        Route("/jobs/{job_id}/resume", resume, methods=["POST"]),
        Route("/jobs/{job_id}/otp", otp, methods=["POST"]),
        Route("/jobs/{job_id}/submit", submit, methods=["POST"]),
        Route("/jobs/{job_id}/cancel", cancel, methods=["POST"]),
    ]
    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.manager = mgr
    return app


app = create_app()
