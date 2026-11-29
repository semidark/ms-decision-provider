"""Test-only mirror of Hermes ``agent.redact`` for the local approval summary.

Redacts obvious credential shapes while leaving ordinary command text alone —
over-redaction would hide the action the human is being asked to approve, and
under-redaction would leak a key into the approval log.
"""
from __future__ import annotations

import re

_PATTERNS = (
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{6,}\b"), "***"),
    (re.compile(
        r"\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|secret|password|passwd|token)\b"
        r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',}\]]+)",
        re.IGNORECASE,
    ), r"\1\2***"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._+/=-]{6,}", re.IGNORECASE), "Bearer ***"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "***"),
)
_URL_USERINFO = re.compile(r"(\w+://)([^\s/@:]+):([^\s/@]+)@")


def redact_sensitive_text(
    text: str,
    *,
    force: bool = False,
    code_file: bool = False,
    file_read: bool = False,
    redact_url_credentials: bool = False,
) -> str:
    """Apply the credential patterns above; non-matching text passes through."""
    out = str(text)
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    if redact_url_credentials:
        out = _URL_USERINFO.sub(r"\1\2:***@", out)
    return out
