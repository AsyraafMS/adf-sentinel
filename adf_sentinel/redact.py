"""Redaction of secrets in attacker-controlled text before it leaves the process.

Alerts quote request lines, user agents and signature text. Those strings can carry
credentials (an AOF replaying a stolen token, a spray tool putting passwords in the
query string). :func:`redact` replaces the secret part with ``[REDACTED]`` while keeping
enough structure for a responder to understand what happened.

Rules, applied in order:

1. ``scheme://user:pass@host``      -> ``scheme://user:[REDACTED]@host``
2. ``Bearer <tok>`` / ``Basic <b64>`` -> ``Bearer [REDACTED]``
3. JWTs (``eyJ…``)                  -> ``[REDACTED-JWT]``
4. ``Cookie:`` / ``Set-Cookie:`` header values -> redacted to end of line
5. sensitive ``key=value`` / ``key: value`` pairs (password, passwd, pwd, token, secret,
   api_key, apikey, authorization, cookie, set-cookie, session, jwt — also as part of a
   longer key such as ``access_token`` or ``x-api-key``)
6. long random-looking query values (> 32 chars of ``[A-Za-z0-9_-]``)
"""

from __future__ import annotations

import re

MARK = "[REDACTED]"

_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,15}://)([^/\s:@?#]{1,256}):([^/\s@?#]{1,256})@")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/\-]+=*)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}(?:\.[A-Za-z0-9_\-]*){0,2}")
_COOKIE_HDR_RE = re.compile(r"(?i)\b(set-cookie|cookie)(\s*:\s*)([^\r\n]+)")
_SENSITIVE = r"(?:password|passwd|pwd|token|secret|api_key|apikey|api-key|authorization|set-cookie|cookie|session|jwt)"
_KV_RE = re.compile(
    r"(?i)(?P<key>[A-Za-z0-9_.\-\[\]]*" + _SENSITIVE + r"[A-Za-z0-9_.\-\[\]]*)"
    r"(?P<sep>\"?\s*[=:]\s*\"?)"
    r"(?P<val>[^&;\s\"',}\]]+)")
_LONG_VALUE_RE = re.compile(r"(?<=[=])([A-Za-z0-9_\-]{33,})(?=$|[&#;\s\"'])")


def _kv_sub(m: re.Match[str]) -> str:
    val = m.group("val")
    if val.startswith("[REDACTED") or val.lower() in ("bearer", "basic"):
        return m.group(0)
    return f"{m.group('key')}{m.group('sep')}{MARK}"


def redact(text: str) -> str:
    """Return *text* with secrets replaced by ``[REDACTED]`` markers."""
    if not text or not isinstance(text, str):
        return text if isinstance(text, str) else ""
    out = _USERINFO_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}:{MARK}@", text)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", out)
    out = _JWT_RE.sub("[REDACTED-JWT]", out)
    out = _COOKIE_HDR_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", out)
    out = _KV_RE.sub(_kv_sub, out)
    out = _LONG_VALUE_RE.sub(MARK, out)
    return out
