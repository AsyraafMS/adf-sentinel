"""Suricata signatures -> findings (category/severity from rule metadata or the SID map)."""

from __future__ import annotations

from collections import OrderedDict
from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import AlertEvent, Finding, evidence_item, sev_rank
from adf_sentinel.state import Cooldown


@register
class SignatureDetector(Detector):
    """``signature``: one finding per (asset, entity, sid), re-emitted at most every 30 s."""

    name = "signature"
    REEMIT_S = 30.0
    MAX_KEYS = 50_000

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        self.cool = Cooldown(self.REEMIT_S)
        self.counts: OrderedDict[str, list[float]] = OrderedDict()  # key -> [first_ts, count]

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, AlertEvent):
            return []
        key = f"signature|{ev.asset}|{ev.entity}|{ev.signature_id}"
        entry = self.counts.pop(key, None) or [ev.ts, 0]
        entry[1] += 1
        self.counts[key] = entry
        if len(self.counts) > self.MAX_KEYS:
            self.counts.popitem(last=False)
        if not self.cool.allow(key, ev.ts, sev_rank(ev.severity)):
            return []
        rec = RECOMMENDED.get(ev.category, RECOMMENDED["signature"])
        title = ev.title or ev.signature
        return [Finding(
            category=ev.category, severity=ev.severity,
            title=f"Suricata {ev.category}: {title}", basis="measured", key=key, ts=ev.ts,
            first_ts=entry[0], count=int(entry[1]), asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": f"suricata:{ev.signature_id}", "msg": ev.signature,
                         "count": int(entry[1]), "signature_id": ev.signature_id}],
            evidence=[evidence_item(ev)],
            features={"signature_id": ev.signature_id, "sensor": "suricata"},
            recommended=list(rec))]

    def prune(self, now: float) -> None:
        horizon = now - max(self.cfg.policy["dedupe_window_s"], 3600.0)
        for key in [k for k, v in self.counts.items() if v[0] < horizon]:
            del self.counts[key]

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot(), "counts": dict(self.counts)}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))
        self.counts = OrderedDict((str(k), [float(v[0]), float(v[1])])
                                  for k, v in snap.get("counts", {}).items())
