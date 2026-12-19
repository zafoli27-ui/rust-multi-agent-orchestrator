"""Read-only CAPTCHA, anti-bot challenge, and unresolvable human-gate detection.

This module strictly detects challenges so the worker can pause safely for a human
in noVNC. It never attempts to solve, compute, click through, or bypass any challenge.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

CAPTCHA_SIGNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("cloudflare-turnstile", re.compile(r"(?i)(?:challenges\.cloudflare\.com|cf-turnstile|turnstile)")),
    ("google-recaptcha", re.compile(r"(?i)(?:google\.com/recaptcha|recaptcha/api|g-recaptcha)")),
    ("hcaptcha", re.compile(r"(?i)(?:hcaptcha\.com|h-captcha)")),
    ("arkose-funcaptcha", re.compile(r"(?i)(?:arkoselabs\.com|funcaptcha|client-api\.arkoselabs)")),
    ("datadome-waf", re.compile(r"(?i)(?:captcha-delivery\.com|datadome)")),
    ("perimeterx-waf", re.compile(r"(?i)(?:px-captcha|perimeterx)")),
    ("aws-waf-captcha", re.compile(r"(?i)(?:aws-waf-captcha|awswaf\.com/.*captcha)")),
]

HUMAN_GATE_TEXT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("verify-human-en", re.compile(r"(?i)\b(?:verify\s+(?:that\s+)?you\s+are\s+(?:a\s+)?human|i['’]?m\s+not\s+a\s+robot|checking\s+your\s+browser|just\s+a\s+moment\.\.\.)\b")),
    ("verify-human-fr", re.compile(r"(?i)\b(?:v[ée]rifiez\s+que\s+vous\s+[êe]tes\s+(?:un\s+)?humain|je\s+ne\s+suis\s+pas\s+un\s+robot|v[ée]rification\s+de\s+s[ée]curit[ée])\b")),
]

UNRESOLVABLE_WALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("login-or-sso-required", re.compile(r"(?i)\b(?:sign\s+in\s+to\s+apply|log\s+in\s+to\s+continue|two-factor\s+authentication|verification\s+code\s+sent|connectez-vous\s+pour\s+postuler|authentification\s+[àa]\s+deux\s+facteurs)\b")),
    ("video-or-assessment-required", re.compile(r"(?i)\b(?:record\s+a\s+video\s+interview|complete\s+this\s+coding\s+assessment|entrevue\s+vid[ée]o\s+obligatoire)\b")),
]


@dataclass(frozen=True)
class CaptchaDetection:
    detected: bool
    reason: str = ""
    matched_signals: list[str] = field(default_factory=list)


def detect_captcha_signals(
    *,
    url: str = "",
    html_snippet: str = "",
    iframe_srcs: list[str] | None = None,
    visible_text: str = "",
) -> CaptchaDetection:
    """Detect CAPTCHA widgets, iframes, or anti-bot human-verification pages."""
    matched: list[str] = []
    iframe_blob = "\n".join(iframe_srcs or [])
    structural_blob = f"{url}\n{iframe_blob}\n{html_snippet}"

    for label, pat in CAPTCHA_SIGNAL_PATTERNS:
        if pat.search(structural_blob):
            matched.append(label)

    for label, pat in HUMAN_GATE_TEXT_PATTERNS:
        if pat.search(visible_text) or pat.search(html_snippet):
            matched.append(label)

    if matched:
        uniq = list(dict.fromkeys(matched))
        return CaptchaDetection(
            detected=True,
            reason=f"CAPTCHA / anti-bot gate detected: {', '.join(uniq)}",
            matched_signals=uniq,
        )
    return CaptchaDetection(detected=False)


def detect_unresolvable_gate(
    *,
    visible_text: str = "",
    form_fields: list[dict[str, Any]] | None = None,
) -> str | None:
    """Return a pause reason if the page is a login/MFA/assessment gate with no fillable form fields."""
    fields = form_fields or []
    fillable = [
        f
        for f in fields
        if (f.get("type") or "").lower() not in ("hidden", "submit", "button", "reset", "password")
    ]
    if fillable:
        return None
    for label, pat in UNRESOLVABLE_WALL_PATTERNS:
        if pat.search(visible_text):
            return f"Human step required ({label}): no fillable ATS fields available"
    return None
