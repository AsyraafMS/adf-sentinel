"""Distributed reconnaissance: multiple sources sweeping the same asset within a window.

An evasion-resistant, UA-agnostic multi-source signal: an attacker rotating egress IPs
and spoofing browser User-Agents can stay well below single-source ``recon`` thresholds
while collectively probing an asset.

Per asset, we keep a sliding ``distributed_window_s`` window of HTTP events grouped by
entity (bounded to ``MAX_ENTITIES_PER_ASSET`` LRU entities per asset and a bounded deque
per entity). An entity qualifies as a contributing recon source when it has at least
``distributed_min_paths`` in-window HTTP requests **and** at least ``MIN_4XX_RATIO``
(50%) of its responses with a numeric HTTP status are 4xx (matching ``campaign``'s
hardened ``enum`` stage so ordinary 200-OK multi-user browsing never triggers).

When at least ``distributed_min_sources`` qualifying entities exist for an asset and the
union of their in-window paths is at least ``distributed_min_paths``, emits an inferred
``recon`` (``medium``) finding keyed by ``distributed|<asset>``. Independent of
``campaign`` (never mutates events or feeds campaign state).
"""

from __future__ import annotations

from collections import OrderedDict, deque
from typing import Any

from adf_sentinel.detectors.base import AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item
from adf_sentinel.state import Cooldown, EntityStore

MAX_ASSETS = 1000
MAX_ENTITIES_PER_ASSET = 5000
MAX_PATH_LEN = 256
MIN_4XX_RATIO = 0.5
REEMIT_S = 60.0

DISTRIBUTED_RECOMMENDED: tuple[str, ...] = (
    "Check whether the sources belong to an authorised scan service, partner, or CDN egress pool.",
    "Confirm no single source is authorised before rate-limiting or blocking the offending sources.",
)


class _EntityBucket:
    __slots__ = ("events", "n_status", "n_4xx", "sample")

    def __init__(self) -> None:
        self.events: deque[tuple[float, str, int]] = deque()
        self.n_status = 0
        self.n_4xx = 0
        self.sample: dict[str, Any] | None = None

    def _popleft(self) -> None:
        _, _, old_status = self.events.popleft()
        if old_status > 0:
            self.n_status -= 1
            if 400 <= old_status < 500:
                self.n_4xx -= 1

    def add(self, ts: float, path: str, status: int, sample: dict[str, Any] | None, maxlen: int) -> None:
        while len(self.events) >= maxlen:
            self._popleft()
        self.events.append((ts, path, status))
        if status > 0:
            self.n_status += 1
            if 400 <= status < 500:
                self.n_4xx += 1
        if sample is not None:
            self.sample = sample

    def trim(self, cutoff: float) -> None:
        while self.events and self.events[0][0] < cutoff:
            self._popleft()


class _AssetState:
    __slots__ = ("entities",)

    def __init__(self) -> None:
        self.entities: OrderedDict[str, _EntityBucket] = OrderedDict()


@register
class DistributedDetector(Detector):
    """``distributed``: multi-source reconnaissance against a single asset."""

    name = "distributed"

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        d = cfg.detect
        self.window_s = float(d["distributed_window_s"])
        self.min_sources = int(d["distributed_min_sources"])
        self.min_paths = int(d["distributed_min_paths"])
        self.max_entities = MAX_ENTITIES_PER_ASSET
        self.max_events_per_entity = max(self.min_paths * 20, 500)
        self.store: EntityStore[_AssetState] = EntityStore(
            _AssetState, ttl_s=self.window_s * 2, max_keys=MAX_ASSETS,
        )
        self.cool = Cooldown(REEMIT_S)

    def _qualifies(self, bucket: _EntityBucket) -> bool:
        if len(bucket.events) < self.min_paths:
            return False
        return bucket.n_status > 0 and (bucket.n_4xx / bucket.n_status) >= MIN_4XX_RATIO

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event) or not ev.asset or not ev.entity:
            return []
        st = self.store.get((ev.asset,), ev.ts)
        bucket = st.entities.get(ev.entity)
        if bucket is None:
            bucket = _EntityBucket()
            st.entities[ev.entity] = bucket
        else:
            st.entities.move_to_end(ev.entity)
        while len(st.entities) > self.max_entities:
            st.entities.popitem(last=False)

        path = ev.path.split("?", 1)[0][:MAX_PATH_LEN] if ev.path else ""
        sample = evidence_item(ev)
        sample["entity"] = ev.entity
        bucket.add(ev.ts, path, int(ev.status), sample, self.max_events_per_entity)

        cutoff = ev.ts - self.window_s
        bucket.trim(cutoff)
        if not self._qualifies(bucket):
            return []

        qualifying: list[tuple[str, _EntityBucket]] = []
        stale: list[str] = []
        for ent, b in st.entities.items():
            b.trim(cutoff)
            if not b.events:
                stale.append(ent)
            elif self._qualifies(b):
                qualifying.append((ent, b))
        for ent in stale:
            del st.entities[ent]

        if len(qualifying) < self.min_sources:
            return []

        union_paths = {p for _, b in qualifying for _, p, _ in b.events if p}
        if len(union_paths) < self.min_paths:
            return []

        key = f"distributed|{ev.asset}"
        if not self.cool.allow(key, ev.ts):
            return []

        qualifying.sort(key=lambda item: (-len(item[1].events), item[0]))
        n_sources = len(qualifying)
        n_paths = len(union_paths)
        top_sources = [ent for ent, _ in qualifying[:5]]
        evidence = [b.sample for _, b in qualifying if b.sample is not None][:2]
        total_requests = sum(len(b.events) for _, b in qualifying)
        first_ts = min(t for _, b in qualifying for t, _, _ in b.events)

        return [Finding(
            category="recon",
            severity="medium",
            title=f"Distributed reconnaissance against {ev.asset}: "
                  f"{n_sources} sources, {n_paths} paths in {int(self.window_s)}s",
            basis="inferred",
            key=key,
            ts=ev.ts,
            first_ts=first_ts,
            count=total_requests,
            asset=ev.asset,
            src="",
            entity="",
            detections=[{
                "rule": "adfs:distributed",
                "msg": f"{n_sources} sources swept {n_paths} distinct paths within {int(self.window_s)}s",
                "count": total_requests,
            }],
            evidence=evidence,
            features={
                "sources": n_sources,
                "paths": n_paths,
                "window_s": self.window_s,
                "top_sources": top_sources,
            },
            recommended=list(DISTRIBUTED_RECOMMENDED),
        )]

    def prune(self, now: float) -> None:
        self.store.prune(now)
        self.cool.prune(now)
        cutoff = now - self.window_s
        for _, st in self.store.items():
            stale = []
            for ent, b in st.entities.items():
                b.trim(cutoff)
                if not b.events:
                    stale.append(ent)
            for ent in stale:
                del st.entities[ent]

    def snapshot(self) -> dict[str, Any]:
        return {
            "cool": self.cool.snapshot(),
            "store": self.store.snapshot(
                lambda st: {
                    ent: {
                        "events": [[t, p, s] for t, p, s in b.events],
                        "sample": b.sample,
                    }
                    for ent, b in st.entities.items()
                }
            ),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(raw: Any) -> _AssetState:
            st = _AssetState()
            if not isinstance(raw, dict):
                return st
            for ent, entry in raw.items():
                if not isinstance(entry, dict):
                    continue
                b = _EntityBucket()
                raw_sample = entry.get("sample")
                sample = dict(raw_sample) if isinstance(raw_sample, dict) else None
                for row in entry.get("events", []):
                    try:
                        t = float(row[0])
                        p = str(row[1])[:MAX_PATH_LEN]
                        s = int(row[2]) if len(row) > 2 else 0
                    except (TypeError, ValueError, IndexError):
                        continue
                    b.add(t, p, s, None, self.max_events_per_entity)
                if b.events:
                    b.sample = sample
                    st.entities[str(ent)] = b
                    if len(st.entities) > self.max_entities:
                        st.entities.popitem(last=False)
            return st

        self.store.restore(snap.get("store", []), load)
