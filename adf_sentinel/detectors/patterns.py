"""Request attack-pattern detector (traversal, sensitive files, SQLi, cmd injection, XSS, SSTI/JNDI, null byte).

Patterns live in ``adf_sentinel/data/uri_patterns.toml``. Request paths, query strings, and
(when logged) request bodies are percent-decoded up to two passes before matching (so single-
and double-encoded evasion attempts are caught), while alert evidence always keeps the raw
(redacted) request URI.

:func:`match_patterns` is exposed as a pure helper so :mod:`adf_sentinel.detectors.campaign`
reuses the exact same matching without duplicating regexes.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any
from urllib.parse import unquote, unquote_plus

from adf_sentinel.data import load as load_data
from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item, sev_rank
from adf_sentinel.redact import redact
from adf_sentinel.state import Cooldown

PATTERN_CLASSES: tuple[str, ...] = (
    "traversal",
    "sensitive-file",
    "sqli",
    "cmd-injection",
    "xss",
    "ssti-jndi",
    "null-byte",
    "framework-probe",
    "jwt-none",
)
MAX_PROBE = 4096


def _decode_part(text: str, *, plus: bool = False) -> list[str]:
    """Build deduplicated candidate strings across 2-pass, 1-pass, and raw percent-decoding.

    The most-decoded form comes first so decoded patterns (e.g. ``../``) match preferentially,
    while earlier forms remain available for encoding-only markers such as bare ``%2e%2e``.
    """
    t0 = (text or "")[:MAX_PROBE]
    if not t0:
        return []
    t1 = unquote_plus(t0) if plus else unquote(t0)
    t2 = unquote(t1) if "%" in t1 else t1
    out: list[str] = []
    for candidate in (t2, t1, t0):
        if candidate and candidate not in out:
            out.append(candidate[:MAX_PROBE])
    return out


class PatternTable:
    """Compiled URI/body pattern table with bounded LRU memoisation."""

    def __init__(self, entries: list[dict[str, Any]] | None = None, cache_size: int = 8192):
        if entries is None:
            entries = load_data("uri_patterns.toml").get("pattern", [])
        self.entries: list[tuple[str, str, re.Pattern[str]]] = []
        for entry in entries:
            cls = str(entry.get("class", ""))
            if cls not in PATTERN_CLASSES:
                raise ValueError(f"uri_patterns: bad class {cls!r} for {entry.get('name')!r}")
            name = str(entry["name"])
            rx = re.compile(str(entry["pattern"]), re.IGNORECASE)
            self.entries.append((cls, name, rx))
        self._cache: OrderedDict[tuple[str, str, str], tuple[tuple[str, str, str], ...]] = OrderedDict()
        self._cache_size = cache_size

    def match_with_source(self, path: str, query: str = "", body: str = "") -> list[tuple[str, str, str]]:
        """Return ``[(class, pattern_name, source), ...]`` — at most one match per pattern class.

        ``source`` is ``"path"``, ``"query"``, or ``"body"``.
        """
        p = path if isinstance(path, str) else ""
        q = query if isinstance(query, str) else ""
        b = body if isinstance(body, str) else ""
        if not q and "?" in p:
            p, _, q = p.partition("?")
        if not p and not q and not b:
            return []
        cache_key = (p[:MAX_PROBE], q[:MAX_PROBE], b[:MAX_PROBE])
        cached = self._cache.get(cache_key)
        if cached is not None:
            self._cache.move_to_end(cache_key)
            return list(cached)

        sources: list[tuple[str, list[str]]] = []
        if p:
            sources.append(("path", _decode_part(p, plus=False)))
        if q:
            sources.append(("query", _decode_part(q, plus=True)))
        if b:
            sources.append(("body", _decode_part(b, plus=True)))

        hits: list[tuple[str, str, str]] = []
        seen_classes: set[str] = set()
        for src_name, variants in sources:
            if not variants:
                continue
            for cls, name, rx in self.entries:
                if cls in seen_classes:
                    continue
                if any(rx.search(text) for text in variants):
                    seen_classes.add(cls)
                    hits.append((cls, name, src_name))

        result = tuple(hits)
        self._cache[cache_key] = result
        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)
        return list(result)

    def match(self, path: str, query: str = "", body: str = "") -> list[tuple[str, str]]:
        """Return ``[(class, pattern_name), ...]`` — at most one match per pattern class."""
        return [(cls, name) for cls, name, _src in self.match_with_source(path, query, body)]


_DEFAULT_TABLE: PatternTable | None = None


def default_table() -> PatternTable:
    """Return the lazily-loaded singleton :class:`PatternTable` from ``uri_patterns.toml``."""
    global _DEFAULT_TABLE
    if _DEFAULT_TABLE is None:
        _DEFAULT_TABLE = PatternTable()
    return _DEFAULT_TABLE


def match_patterns(path: str, query: str = "", body: str = "") -> list[tuple[str, str]]:
    """Pure helper: return ``[(class, pattern_name), ...]`` for an HTTP path, query, and body."""
    return default_table().match(path, query, body)


@register
class PatternsDetector(Detector):
    """``patterns``: URI/body attack-pattern hits -> ``attack-attempt`` (medium, measured)."""

    name = "patterns"
    REEMIT_S = 30.0

    def __init__(self, cfg, ua, table: PatternTable | None = None):
        super().__init__(cfg, ua)
        self.table = table if table is not None else default_table()
        self.cool = Cooldown(self.REEMIT_S)

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []
        hits = self.table.match_with_source(ev.path, ev.query, ev.body)
        if not hits:
            return []
        findings: list[Finding] = []
        ev_item = evidence_item(ev)
        safe_path = redact(ev.uri)
        rec = list(RECOMMENDED["attack-attempt"])
        rank = sev_rank("medium")
        for cls, name, source in hits:
            key = f"pattern|{ev.asset}|{ev.entity}|{cls}"
            if not self.cool.allow(key, ev.ts, rank):
                continue
            features: dict[str, Any] = {
                "class": cls,
                "pattern": name,
                "path": safe_path,
                "source": source,
            }
            if source == "body":
                features["body_match"] = True
            findings.append(Finding(
                category="attack-attempt",
                severity="medium",
                title=f"Suspicious URI pattern ({cls}): {name}",
                basis="measured",
                key=key,
                ts=ev.ts,
                first_ts=ev.ts,
                count=1,
                asset=ev.asset,
                src=ev.src,
                entity=ev.entity,
                detections=[{"rule": f"adfs:pattern:{cls}", "msg": name, "count": 1}],
                evidence=[ev_item],
                features=features,
                recommended=rec,
            ))
        return findings

    def prune(self, now: float) -> None:
        self.cool.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot()}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))
