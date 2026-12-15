"""URI attack-pattern detector (traversal, sensitive files, SQLi, cmd injection, XSS, SSTI/JNDI, null byte).

Patterns live in ``aof_watch/data/uri_patterns.toml``. Request paths and query strings are
percent-decoded up to two passes before matching (so single- and double-encoded evasion
attempts are caught), while alert evidence always keeps the raw (redacted) request URI.

:func:`match_patterns` is exposed as a pure helper so :mod:`aof_watch.detectors.campaign`
reuses the exact same matching without duplicating regexes.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any
from urllib.parse import unquote, unquote_plus

from aof_watch.data import load as load_data
from aof_watch.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from aof_watch.model import Event, Finding, evidence_item, sev_rank
from aof_watch.redact import redact
from aof_watch.state import Cooldown

PATTERN_CLASSES: tuple[str, ...] = (
    "traversal",
    "sensitive-file",
    "sqli",
    "cmd-injection",
    "xss",
    "ssti-jndi",
    "null-byte",
)
MAX_PROBE = 4096


def _decode_variants(path: str, query: str) -> list[str]:
    """Build deduplicated candidate strings across raw, 1-pass, and 2-pass percent-decoding.

    The most-decoded form comes first so decoded patterns (e.g. ``../``) match preferentially,
    while earlier forms remain available for encoding-only markers such as bare ``%2e%2e``.
    """
    p0 = (path or "")[:MAX_PROBE]
    q0 = (query or "")[:MAX_PROBE]
    if not q0 and "?" in p0:
        p0, _, q0 = p0.partition("?")

    p1 = unquote(p0)
    q1 = unquote_plus(q0) if q0 else ""
    p2 = unquote(p1) if p1 != p0 else p1
    q2 = unquote(q1) if q1 and ("%" in q1) else q1

    def _join(p: str, q: str) -> str:
        return f"{p}?{q}" if q else p

    out: list[str] = []
    for candidate in (_join(p2, q2), _join(p1, q1), _join(p0, q0)):
        if candidate and candidate not in out:
            out.append(candidate[:MAX_PROBE])
    return out


class PatternTable:
    """Compiled URI pattern table with bounded LRU memoisation."""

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
        self._cache: OrderedDict[tuple[str, str], tuple[tuple[str, str], ...]] = OrderedDict()
        self._cache_size = cache_size

    def match(self, path: str, query: str = "") -> list[tuple[str, str]]:
        """Return ``[(class, pattern_name), ...]`` — at most one match per pattern class."""
        p = path if isinstance(path, str) else ""
        q = query if isinstance(query, str) else ""
        if not p and not q:
            return []
        cache_key = (p[:MAX_PROBE], q[:MAX_PROBE])
        cached = self._cache.get(cache_key)
        if cached is not None:
            self._cache.move_to_end(cache_key)
            return list(cached)

        variants = _decode_variants(p, q)
        hits: list[tuple[str, str]] = []
        seen_classes: set[str] = set()
        for cls, name, rx in self.entries:
            if cls in seen_classes:
                continue
            if any(rx.search(text) for text in variants):
                seen_classes.add(cls)
                hits.append((cls, name))

        result = tuple(hits)
        self._cache[cache_key] = result
        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)
        return list(result)


_DEFAULT_TABLE: PatternTable | None = None


def default_table() -> PatternTable:
    """Return the lazily-loaded singleton :class:`PatternTable` from ``uri_patterns.toml``."""
    global _DEFAULT_TABLE
    if _DEFAULT_TABLE is None:
        _DEFAULT_TABLE = PatternTable()
    return _DEFAULT_TABLE


def match_patterns(path: str, query: str = "") -> list[tuple[str, str]]:
    """Pure helper: return ``[(class, pattern_name), ...]`` for an HTTP path and query."""
    return default_table().match(path, query)


@register
class PatternsDetector(Detector):
    """``patterns``: URI attack-pattern hits -> ``attack-attempt`` (medium, measured)."""

    name = "patterns"
    REEMIT_S = 30.0

    def __init__(self, cfg, ua, table: PatternTable | None = None):
        super().__init__(cfg, ua)
        self.table = table if table is not None else default_table()
        self.cool = Cooldown(self.REEMIT_S)

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []
        hits = self.table.match(ev.path, ev.query)
        if not hits:
            return []
        findings: list[Finding] = []
        ev_item = evidence_item(ev)
        safe_path = redact(ev.uri)
        rec = list(RECOMMENDED["attack-attempt"])
        rank = sev_rank("medium")
        for cls, name in hits:
            key = f"pattern|{ev.asset}|{ev.entity}|{cls}"
            if not self.cool.allow(key, ev.ts, rank):
                continue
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
                detections=[{"rule": f"aofw:pattern:{cls}", "msg": name, "count": 1}],
                evidence=[ev_item],
                features={"class": cls, "pattern": name, "path": safe_path},
                recommended=rec,
            ))
        return findings

    def prune(self, now: float) -> None:
        self.cool.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot()}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))
