"""Redaksi secret/token dari teks bebas (log, evidence, report)."""
from __future__ import annotations

import re

_MASK = "***REDACTED***"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Header-style secrets
    (re.compile(r"(?i)\b(authorization|proxy-authorization)\s*[:=]\s*([^\r\n,;]+)"), r"\1: " + _MASK),
    (re.compile(r"(?i)\b(set-cookie|cookie)\s*[:=]\s*([^\r\n]+)"), r"\1: " + _MASK),
    (re.compile(r"(?i)\b(x-api-key|x-auth-token|api-key|apikey|x-csrf-token|x-xsrf-token)\s*[:=]\s*([^\s,;]+)"), r"\1: " + _MASK),
    # key=value / JSON "key": "value"
    (
        re.compile(
            r"(?i)([\"']?(?:password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|"
            r"api_?key|auth_?token|session_?id|private_?key|secret_?key|new_password|current_password)[\"']?\s*[:=]\s*[\"']?)"
            r"([^\"'\s,&}]+)"
        ),
        r"\1" + _MASK,
    ),
    # Userinfo di URL: scheme://user:pass@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1" + _MASK + "@"),
    # JWT
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), _MASK),
    # Token dengan prefix khas
    (
        re.compile(
            r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"
            r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
            r"|\bglpat-[A-Za-z0-9_-]{16,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
            r"|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b|\bAIza[0-9A-Za-z_-]{30,}\b"
            r"|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"
            r"|\bkey-[0-9a-f]{32}\b|\bnpm_[A-Za-z0-9]{30,}\b|\bpypi-[A-Za-z0-9_-]{30,}\b"
        ),
        _MASK,
    ),
    # Private key block
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "-----BEGIN PRIVATE KEY-----" + _MASK + "-----END PRIVATE KEY-----",
    ),
    # Credential di connection string
    (re.compile(r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^/\s:@]+):([^/\s@]+)@"), r"\1:" + _MASK + "@"),
]

_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|private_?key|credential|auth|bearer|cookie|session)"
)


def redact_text(text: str | None, limit: int | None = None) -> str:
    """Samarkan secret yang dikenal; opsional potong panjang teks."""
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    if limit is not None and len(out) > limit:
        out = out[:limit] + f"\n… [dipotong, total {len(out)} karakter]"
    return out


def is_sensitive_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key or ""))


# Nama key yang mirip kata sensitif tetapi sebenarnya hanya referensi, bukan rahasia.
_NON_SECRET_KEYS = {"auth_profile", "auth-profile"}


def redact_mapping(data: dict, *, keep: set[str] | None = None) -> dict:
    """Redaksi dict berdasarkan nama key (untuk options/evidence terstruktur)."""
    keep = keep or set()
    out = {}
    for k, v in (data or {}).items():
        if k in keep or k in _NON_SECRET_KEYS:
            out[k] = v
        elif is_sensitive_key(str(k)) and not isinstance(v, (dict, list)):
            out[k] = _MASK if v not in (None, "") else v
        elif isinstance(v, dict):
            out[k] = redact_mapping(v, keep=keep)
        elif isinstance(v, list):
            out[k] = [redact_mapping(i, keep=keep) if isinstance(i, dict) else (redact_text(i) if isinstance(i, str) else i) for i in v]
        else:
            out[k] = v
    return out
