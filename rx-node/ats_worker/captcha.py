"""Read-only CAPTCHA, anti-bot challenge, and unresolvable human-gate detection.

This module strictly detects challenges so the worker can pause safely for a human
in noVNC. It never attempts to solve, compute, click through, or bypass any challenge.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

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

OTP_FIELD_RE = re.compile(
    r"(?i)\b(?:"
    r"one-time-code|otp|verification[-_ ]?code|verify[-_ ]?code|"
    r"passcode|security[-_ ]?code|confirmation[-_ ]?code|email[-_ ]?code|"
    r"auth[-_ ]?code|code[-_ ]?de[-_ ]?v[ée]rification|code[-_ ]?[àa][-_ ]?usage[-_ ]?unique"
    r")\b"
)

OTP_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"verification\s+code|one[- ]time\s+(?:code|passcode|password)|"
    r"enter\s+(?:the\s+)?(?:\d[- ]?digit\s+)?code|"
    r"(?:we\s+)?sent\s+(?:a|an|you\s+a)\s+(?:\d[- ]?digit\s+)?(?:verification\s+)?code|"
    r"check\s+your\s+email\s+for\s+(?:a|the)\s+code|"
    r"code\s+de\s+v[ée]rification|code\s+[àa]\s+usage\s+unique|"
    r"(?:saisissez|entrez)\s+le\s+code|"
    r"code\s+(?:envoy[ée]|re[çc]u)\s+par\s+(?:courriel|e[-]?mail)"
    r")"
)

OTP_EXCLUDED_TYPES = {"hidden", "submit", "button", "reset", "file", "checkbox", "radio"}


@dataclass(frozen=True)
class CaptchaDetection:
    detected: bool
    reason: str = ""
    matched_signals: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OtpDetection:
    detected: bool
    reason: str = ""
    otp_selectors: list[str] = field(default_factory=list)
    submit_selectors: list[str] = field(default_factory=list)
    domain_hint: str = ""


def extract_domain_hint(url: str) -> str:
    """Extract normalized ATS hostname without leading 'www.' for OTP email matching."""
    host = (urlparse(url or "").hostname or "").strip().lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def detect_otp_screen(
    *,
    url: str = "",
    html_snippet: str = "",
    visible_text: str = "",
    form_fields: list[dict[str, Any]] | None = None,
    submit_selectors: list[str] | None = None,
) -> OtpDetection:
    """Detect email verification / OTP code screens (Workday, Taleo, iCIMS, FR/EN)."""
    fields = form_fields or []
    has_file_input = any(str(f.get("type") or "").lower() == "file" for f in fields)
    visible_text_inputs = [
        f
        for f in fields
        if f.get("visible") is not False
        and str(f.get("type") or "text").lower() not in OTP_EXCLUDED_TYPES
        and str(f.get("selector") or "").strip()
    ]

    explicit_selectors: list[str] = []
    single_digit_selectors: list[str] = []
    non_email_inputs: list[dict[str, Any]] = []

    for f in visible_text_inputs:
        sel = str(f.get("selector") or "").strip()
        ftype = str(f.get("type") or "text").lower()
        autocomplete = str(f.get("autocomplete") or "").strip().lower()
        maxlength = str(f.get("maxlength") or "").strip()
        hint = " ".join(
            str(f.get(k) or "")
            for k in ("name", "id", "label", "placeholder", "aria_label", "autocomplete")
        ).strip()

        if ftype != "email":
            non_email_inputs.append(f)

        if autocomplete == "one-time-code" or OTP_FIELD_RE.search(hint):
            explicit_selectors.append(sel)

        if maxlength == "1" and ftype in ("text", "tel", "number", "password"):
            single_digit_selectors.append(sel)

    text_matches_otp = bool(OTP_TEXT_RE.search(visible_text) or OTP_TEXT_RE.search(html_snippet))

    matched_selectors: list[str] = []
    if explicit_selectors:
        matched_selectors = list(dict.fromkeys(explicit_selectors))
    elif 4 <= len(single_digit_selectors) <= 8:
        digit_hint_blob = " ".join(
            f"{f.get('inputmode') or ''} {f.get('name') or ''} {f.get('id') or ''} {f.get('aria_label') or ''}"
            for f in visible_text_inputs
        )
        if text_matches_otp or re.search(r"(?i)\b(?:numeric|digit|otp|code|pin|char)\b", digit_hint_blob):
            matched_selectors = list(dict.fromkeys(single_digit_selectors))
    elif (
        text_matches_otp
        and not has_file_input
        and 1 <= len(non_email_inputs) <= 2
    ):
        matched_selectors = [str(f["selector"]).strip() for f in non_email_inputs]

    # Avoid false positives on full application forms unless an explicit OTP field matched.
    if not explicit_selectors and (has_file_input or len(non_email_inputs) >= 3):
        if not (4 <= len(single_digit_selectors) <= 8 and matched_selectors):
            return OtpDetection(detected=False)

    if not matched_selectors:
        return OtpDetection(detected=False)

    return OtpDetection(
        detected=True,
        reason="Email verification / OTP code required",
        otp_selectors=matched_selectors,
        submit_selectors=list(submit_selectors or []),
        domain_hint=extract_domain_hint(url),
    )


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
