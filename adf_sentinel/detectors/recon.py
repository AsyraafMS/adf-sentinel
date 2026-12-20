"""Reconnaissance: many requests to many distinct paths from one entity in a short window."""

from __future__ import annotations

import math
from collections import Counter, deque
from statistics import median
from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item
from adf_sentinel.state import Cooldown, EntityStore


class _ReconState:
    __slots__ = ("window", "paths", "recent")

    def __init__(self, maxlen: int):
        self.window: deque[tuple[float, str, int]] = deque()
        self.paths: Counter[str] = Counter()
        self.recent: deque[Event] = deque(maxlen=10)


def path_entropy_bits(paths: Counter[str]) -> float:
    """Shannon entropy (bits) of the request distribution over distinct paths."""
    total = sum(paths.values())
    if total <= 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in paths.values() if c)


def median_gap(times: list[float]) -> float:
    times = sorted(times)
    gaps = [b - a for a, b in zip(times, times[1:])]
    return float(median(gaps)) if gaps else 0.0


@register
class ReconDetector(Detector):
    """``recon``: >= recon_min_requests to >= recon_min_paths distinct paths in recon_window_s."""

    name = "recon"

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        d = cfg.detect
        self.window_s = float(d["recon_window_s"])
        self.min_requests = int(d["recon_min_requests"])
        self.min_paths = int(d["recon_min_paths"])
        self.maxlen = max(self.min_requests * 4, 2000)
        self.store: EntityStore[_ReconState] = EntityStore(lambda: _ReconState(self.maxlen),
                                                           ttl_s=self.window_s * 2)
        self.cool = Cooldown(self.window_s)

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []
        st = self.store.get((ev.asset, ev.entity), ev.ts)
        st.window.append((ev.ts, ev.path, ev.status))
        st.paths[ev.path] += 1
        st.recent.append(ev)
        cutoff = ev.ts - self.window_s
        while st.window and (st.window[0][0] < cutoff or len(st.window) > self.maxlen):
            _, old_path, _ = st.window.popleft()
            st.paths[old_path] -= 1
            if st.paths[old_path] <= 0:
                del st.paths[old_path]
        requests, distinct = len(st.window), len(st.paths)
        if requests < self.min_requests or distinct < self.min_paths:
            return []
        key = f"recon|{ev.asset}|{ev.entity}"
        if not self.cool.allow(key, ev.ts):
            return []
        times = [t for t, _, _ in st.window]
        statuses = [s for _, _, s in st.window]
        not_found = sum(1 for s in statuses if s == 404)
        errors4xx = sum(1 for s in statuses if 400 <= s < 500)
        tools = sorted({e.tool for e in st.recent if e.tool})
        return [Finding(
            category="recon", severity="medium",
            title=f"Reconnaissance: {requests} requests to {distinct} distinct paths in "
                  f"{int(self.window_s)}s", basis="measured", key=key, ts=ev.ts,
            first_ts=min(times), count=requests, asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": "adfs:recon", "msg": f"{distinct} distinct paths / {requests} requests "
                         f"within {int(self.window_s)}s", "count": requests}],
            evidence=[evidence_item(e) for e in st.recent],
            features={
                "requests": requests, "distinct_paths": distinct, "window_s": self.window_s,
                "path_entropy_bits": round(path_entropy_bits(st.paths), 2),
                "median_gap_s": round(median_gap(times), 3),
                "status_404_ratio": round(not_found / requests, 2),
                "status_4xx_ratio": round(errors4xx / requests, 2),
                "tools_seen": tools,
            },
            recommended=list(RECOMMENDED["recon"]))]

    def prune(self, now: float) -> None:
        self.store.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot(),
                "store": self.store.snapshot(lambda s: [list(x) for x in s.window])}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(rows: Any) -> _ReconState:
            st = _ReconState(self.maxlen)
            for t, p, s in rows:
                st.window.append((float(t), str(p), int(s)))
                st.paths[str(p)] += 1
            return st
        self.store.restore(snap.get("store", []), load)
