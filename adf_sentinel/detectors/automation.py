"""Static-less automation: high-rate HTTP bursts that never fetch static page assets.

An evasion-resistant, low-severity inferred signal aimed at automated clients and
UA-spoofing agents that interact with dynamic or API endpoints without ever loading
browser static resources (CSS, JS, images, fonts).

Per ``(asset, entity)``, keeps a sliding ``automation_window_s`` window of HTTP events
and fires when in-window requests ``>= automation_min_requests``, static-asset requests
``== 0``, and distinct paths ``>= MIN_DISTINCT_PATHS`` (5). Known ``offensive`` scanner
User-Agents (already alerted by ``tool-fingerprint``) are skipped to avoid redundant
low-severity alerts alongside scanner fingerprints. Independent of ``campaign``.
"""

from __future__ import annotations

from collections import Counter, deque
from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item
from adf_sentinel.state import Cooldown, EntityStore

MIN_DISTINCT_PATHS = 5
MAX_PATH_LEN = 256
REEMIT_S = 60.0


class _AutomationState:
    __slots__ = ("window", "paths", "static_count", "samples")

    def __init__(self) -> None:
        self.window: deque[tuple[float, str, bool]] = deque()
        self.paths: Counter[str] = Counter()
        self.static_count = 0
        self.samples: deque[dict[str, Any]] = deque(maxlen=2)

    def _popleft(self) -> None:
        _, old_path, old_static = self.window.popleft()
        self.paths[old_path] -= 1
        if self.paths[old_path] <= 0:
            del self.paths[old_path]
        if old_static:
            self.static_count -= 1

    def add(self, ts: float, path: str, is_static: bool, sample: dict[str, Any] | None, maxlen: int) -> None:
        while len(self.window) >= maxlen:
            self._popleft()
        self.window.append((ts, path, is_static))
        self.paths[path] += 1
        if is_static:
            self.static_count += 1
        if sample is not None:
            self.samples.append(sample)

    def trim(self, cutoff: float) -> None:
        while self.window and self.window[0][0] < cutoff:
            self._popleft()


@register
class AutomationDetector(Detector):
    """``automation``: static-less HTTP burst across distinct paths (low, inferred)."""

    name = "automation"

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        d = cfg.detect
        self.window_s = float(d["automation_window_s"])
        self.min_requests = int(d["automation_min_requests"])
        self.static_extensions: tuple[str, ...] = tuple(
            str(ext).lower() for ext in d["automation_static_extensions"]
        )
        self.maxlen = max(self.min_requests * 4, 2000)
        self.store: EntityStore[_AutomationState] = EntityStore(
            _AutomationState, ttl_s=self.window_s * 2,
        )
        self.cool = Cooldown(REEMIT_S)

    def _is_static(self, path: str) -> bool:
        return path.lower().endswith(self.static_extensions)

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event) or not ev.asset or not ev.entity:
            return []
        if not ev.tool and not ev.tool_class:
            ev.tool, ev.tool_class = self.ua.classify(ev.ua)
        if ev.tool_class == "offensive":
            return []

        clean_path = ev.path.split("?", 1)[0][:MAX_PATH_LEN] if ev.path else ""
        is_static = self._is_static(clean_path)

        st = self.store.get((ev.asset, ev.entity), ev.ts)
        st.add(ev.ts, clean_path, is_static, evidence_item(ev), self.maxlen)
        st.trim(ev.ts - self.window_s)

        requests = len(st.window)
        distinct = len(st.paths)
        if requests < self.min_requests or st.static_count != 0 or distinct < MIN_DISTINCT_PATHS:
            return []

        key = f"automation|{ev.asset}|{ev.entity}"
        if not self.cool.allow(key, ev.ts):
            return []

        first_ts = min(t for t, _, _ in st.window)
        return [Finding(
            category="automation",
            severity="low",
            title=f"Automated client behaviour: {requests} requests, no static assets and "
                  f"{distinct} distinct paths against {ev.asset} in {int(self.window_s)}s",
            basis="inferred",
            key=key,
            ts=ev.ts,
            first_ts=first_ts,
            count=requests,
            asset=ev.asset,
            src=ev.src,
            entity=ev.entity,
            detections=[{
                "rule": "adfs:automation",
                "msg": f"{requests} requests, 0 static assets, {distinct} distinct paths "
                       f"within {int(self.window_s)}s",
                "count": requests,
            }],
            evidence=list(st.samples),
            features={
                "requests": requests,
                "distinct_paths": distinct,
                "static_requests": 0,
                "window_s": self.window_s,
            },
            recommended=list(RECOMMENDED["automation"]),
        )]

    def prune(self, now: float) -> None:
        self.store.prune(now)
        self.cool.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {
            "cool": self.cool.snapshot(),
            "store": self.store.snapshot(
                lambda st: {
                    "window": [[t, p, s] for t, p, s in st.window],
                    "samples": list(st.samples),
                }
            ),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(raw: Any) -> _AutomationState:
            st = _AutomationState()
            if not isinstance(raw, dict):
                return st
            for row in raw.get("window", []):
                try:
                    t = float(row[0])
                    p = str(row[1])[:MAX_PATH_LEN]
                    s = bool(row[2]) if len(row) > 2 else self._is_static(p)
                except (TypeError, ValueError, IndexError):
                    continue
                st.add(t, p, s, None, self.maxlen)
            for item in raw.get("samples", []):
                if isinstance(item, dict):
                    st.samples.append(dict(item))
            return st

        self.store.restore(snap.get("store", []), load)
