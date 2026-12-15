"""Own-brand phishing / lookalike domain watch (on-demand CLI).

Submodules:
- :mod:`aof_watch.brandwatch.candidates`: pure, deterministic lookalike generation.
- :mod:`aof_watch.brandwatch.enrich`: injectable DNS/RDAP/TLS/HTTP/favicon enrichment with SSRF guards.
- :mod:`aof_watch.brandwatch.scoring`: documented additive risk scoring and severity mapping.
- :mod:`aof_watch.brandwatch.runner`: orchestration, state diffing, Policy/Outbox integration.
"""

from __future__ import annotations

from aof_watch.brandwatch.candidates import (
    generate_candidates,
    generate_candidates_for_domains,
    is_valid_domain,
    is_valid_label,
    normalize_domain,
    split_domain,
)
from aof_watch.brandwatch.scoring import (
    SEVERITY_HIGH_THRESHOLD,
    SEVERITY_MEDIUM_THRESHOLD,
    WEIGHTS,
    ScoreResult,
    score_candidate,
    score_to_severity,
)

__all__ = [
    "SEVERITY_HIGH_THRESHOLD",
    "SEVERITY_MEDIUM_THRESHOLD",
    "WEIGHTS",
    "ScoreResult",
    "generate_candidates",
    "generate_candidates_for_domains",
    "is_valid_domain",
    "is_valid_label",
    "normalize_domain",
    "score_candidate",
    "score_to_severity",
    "split_domain",
]
