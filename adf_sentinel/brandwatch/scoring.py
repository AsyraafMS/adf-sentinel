"""Risk scoring and severity mapping for lookalike brandwatch candidates.

Each enrichment signal contributes a fixed, capped weight; the total is summed,
clamped to ``[0.0, 1.0]``, and rounded to 2 decimal places.

Signal weight table
-------------------

===============================================================  ======
Signal                                                           Weight
===============================================================  ======
``resolves`` (candidate has >= 1 DNS A/AAAA record)                0.15
``rdap_recent`` (RDAP registration age < 30 days)                  0.25
``rdap_recent`` (RDAP registration age >= 30 and < 90 days)        0.10
``title_brand`` (page ``<title>`` contains brand label, ci)        0.20
``favicon_match`` (favicon SHA-256 equals brand baseline)          0.25
``password_form`` (password input or login-looking form)           0.15
``tls_brand`` (TLS CN/SAN contains brand label or lookalike)       0.10
``multi_reason`` (candidate matched >= 2 generation reasons)       0.05
===============================================================  ======

Severity thresholds
-------------------

- ``score >= 0.60`` -> ``"high"``
- ``score >= 0.35`` -> ``"medium"``
- ``score < 0.35``  -> ``"low"``

Only candidates that resolve in DNS are scored and eligible to emit alerts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from adf_sentinel.brandwatch.candidates import fold_unicode_homoglyphs, split_domain

WEIGHTS: dict[str, float] = {
    "resolves": 0.15,
    "rdap_age_lt_30d": 0.25,
    "rdap_age_lt_90d": 0.10,
    "title_brand": 0.20,
    "favicon_match": 0.25,
    "password_form": 0.15,
    "tls_brand": 0.10,
    "multi_reason": 0.05,
}

SEVERITY_HIGH_THRESHOLD = 0.60
SEVERITY_MEDIUM_THRESHOLD = 0.35


@dataclass(frozen=True)
class ScoreResult:
    """Computed risk score, severity, and per-signal weight breakdown."""

    score: float
    severity: str
    signals: dict[str, float]


def score_to_severity(score: float) -> str:
    """Map a normalised ``0..1`` score to an ADF Sentinel severity string."""
    if score >= SEVERITY_HIGH_THRESHOLD:
        return "high"
    if score >= SEVERITY_MEDIUM_THRESHOLD:
        return "medium"
    return "low"


def _edit_distance(a: str, b: str) -> int:
    """Bounded Levenshtein edit distance for short DNS labels."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _tls_matches_brand(brand_label: str, subject: str | None, san: Sequence[str] | None) -> bool:
    """Return True if TLS cert CN or any SAN contains the brand label or a close lookalike."""
    target = brand_label.lower().strip()
    if not target:
        return False

    names: list[str] = []
    if isinstance(subject, str) and subject.strip():
        names.append(subject.strip())
    if san:
        for entry in san:
            if isinstance(entry, str) and entry.strip():
                names.append(entry.strip())

    for raw in names:
        cleaned = raw.lower().lstrip("*.")
        folded = fold_unicode_homoglyphs(cleaned)
        if target in cleaned or target in folded:
            return True
        # Compare individual DNS labels for close lookalikes (e.g. single-char typosquat certs).
        max_dist = 2 if len(target) >= 8 else (1 if len(target) >= 5 else 0)
        if max_dist > 0:
            for lbl in folded.split("."):
                if not lbl or abs(len(lbl) - len(target)) > max_dist:
                    continue
                if _edit_distance(lbl, target) <= max_dist:
                    return True
    return False


def _title_matches_brand(brand_label: str, title: str | None, baseline_title: str | None) -> bool:
    if not isinstance(title, str) or not title.strip():
        return False
    title_l = title.strip().lower()
    target = brand_label.lower().strip()
    if target and target in title_l:
        return True
    if isinstance(baseline_title, str):
        base_l = baseline_title.strip().lower()
        if len(base_l) >= 8 and title_l == base_l:
            return True
    return False


def score_candidate(
    brand_domain: str,
    *,
    resolves: bool,
    reasons: Sequence[str] = (),
    rdap_age_days: float | None = None,
    title: str | None = None,
    favicon_sha256: str | None = None,
    password_form: bool = False,
    password_inputs: int = 0,
    tls_subject: str | None = None,
    tls_san: Sequence[str] | None = None,
    baseline: dict[str, Any] | None = None,
) -> ScoreResult:
    """Score one candidate domain against its protected *brand_domain* and optional *baseline*."""
    brand_label, _ = split_domain(brand_domain)
    base_favicon = baseline.get("favicon_sha256") if isinstance(baseline, dict) else None
    base_title = baseline.get("title") if isinstance(baseline, dict) else None

    signals: dict[str, float] = {}

    if resolves:
        signals["resolves"] = WEIGHTS["resolves"]

    if rdap_age_days is not None and isinstance(rdap_age_days, (int, float)) and not isinstance(rdap_age_days, bool):
        if rdap_age_days >= 0:
            if rdap_age_days < 30.0:
                signals["rdap_recent"] = WEIGHTS["rdap_age_lt_30d"]
            elif rdap_age_days < 90.0:
                signals["rdap_recent"] = WEIGHTS["rdap_age_lt_90d"]

    if _title_matches_brand(brand_label, title, base_title):
        signals["title_brand"] = WEIGHTS["title_brand"]

    if (
        isinstance(favicon_sha256, str)
        and favicon_sha256
        and isinstance(base_favicon, str)
        and base_favicon
        and favicon_sha256.lower() == base_favicon.lower()
    ):
        signals["favicon_match"] = WEIGHTS["favicon_match"]

    if password_form or (isinstance(password_inputs, int) and password_inputs > 0):
        signals["password_form"] = WEIGHTS["password_form"]

    if _tls_matches_brand(brand_label, tls_subject, tls_san):
        signals["tls_brand"] = WEIGHTS["tls_brand"]

    if len(reasons) >= 2:
        signals["multi_reason"] = WEIGHTS["multi_reason"]

    total = round(min(1.0, max(0.0, sum(signals.values()))), 2)
    return ScoreResult(score=total, severity=score_to_severity(total), signals=signals)
