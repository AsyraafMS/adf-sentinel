"""User-agent fingerprinting (weak signal, emitted once per tool/source/asset).

The UA table lives in ``adf_sentinel/data/ua_signatures.toml``. The engine classifies each
event's UA once (``Event.tool`` / ``Event.tool_class``) so later detectors — notably
``campaign`` — can use the classification without re-matching.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any

from adf_sentinel.data import load as load_data
from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item

UA_CLASSES = ("offensive", "scripted", "browser", "monitor", "other")
TOOL_CLASSES = frozenset({"offensive", "scripted"})  # count towards campaign tool diversity


class UATable:
    """Ordered regex table: first match wins. ``classify`` is memoised (bounded)."""

    def __init__(self, entries: list[dict[str, Any]] | None = None, cache_size: int = 8192):
        if entries is None:
            entries = load_data("ua_signatures.toml").get("ua", [])
        self.entries: list[tuple[str, re.Pattern[str], str]] = []
        for e in entries:
            cls = str(e.get("class", "other"))
            if cls not in UA_CLASSES:
                raise ValueError(f"ua_signatures: bad class {cls!r} for {e.get('name')!r}")
            self.entries.append((str(e["name"]), re.compile(str(e["pattern"])), cls))
        self._cache: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._cache_size = cache_size

    def classify(self, ua: str) -> tuple[str, str]:
        """Return ``(tool_name, class)``; ``("", "")`` when nothing matches."""
        ua = (ua or "").strip()
        if not ua or ua == "-":
            return ("empty-ua", "scripted")
        hit = self._cache.get(ua)
        if hit is not None:
            self._cache.move_to_end(ua)
            return hit
        result = ("", "")
        probe = ua[:1024]
        for name, rx, cls in self.entries:
            if rx.search(probe):
                result = (name, cls)
                break
        self._cache[ua] = result
        if len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)
        return result


@register
class FingerprintDetector(Detector):
    """``tool-fingerprint``: low for offensive tools, info for scripted clients / monitors."""

    name = "tool-fingerprint"
    MAX_SEEN = 100_000

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        self.seen: OrderedDict[str, None] = OrderedDict()

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []
        if not ev.tool and not ev.tool_class:
            ev.tool, ev.tool_class = self.ua.classify(ev.ua)
        if ev.tool_class not in ("offensive", "scripted", "monitor"):
            return []
        key = f"tool-fingerprint|{ev.asset}|{ev.src}|{ev.tool}"
        if key in self.seen:
            return []
        self.seen[key] = None
        if len(self.seen) > self.MAX_SEEN:
            self.seen.popitem(last=False)
        offensive = ev.tool_class == "offensive"
        label = {"offensive": "Offensive tool", "scripted": "Scripted client",
                 "monitor": "Uptime monitor"}[ev.tool_class]
        return [Finding(
            category="tool-fingerprint", severity="low" if offensive else "info",
            title=f"{label} user-agent: {ev.tool}", basis="measured", key=key, ts=ev.ts,
            first_ts=ev.ts, asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": "adfs:tool-fingerprint", "msg": f"User-Agent matched {ev.tool} ({ev.tool_class})",
                         "count": 1}],
            evidence=[evidence_item(ev)],
            features={"tool": ev.tool, "class": ev.tool_class, "weak_signal": True},
            recommended=list(RECOMMENDED["tool-fingerprint"]))]

    def snapshot(self) -> dict[str, Any]:
        return {"seen": list(self.seen)[-20000:]}

    def restore(self, snap: dict[str, Any]) -> None:
        self.seen = OrderedDict((str(k), None) for k in snap.get("seen", []))
