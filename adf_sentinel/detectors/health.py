"""Sensor health: Suricata silent for longer than ``heartbeat_s`` -> ``sensor-health`` (high).

Any eve.json record counts as liveness (``stats`` included). The engine decides what "time"
means: wall-clock arrival time when following live files (a dead sensor produces no events,
so event time would stand still), event time during ``replay``.
"""

from __future__ import annotations

from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, Detector, register
from adf_sentinel.model import Finding, iso
from adf_sentinel.state import Cooldown


@register
class HealthDetector(Detector):
    """``sensor-health``: emitted while the sensor is silent, at most once a minute."""

    name = "sensor-health"
    REEMIT_S = 60.0

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        self.heartbeat_s = float(cfg.heartbeat_s)
        self.enabled = self.heartbeat_s > 0 and bool(cfg.engine.get("eve_path"))
        self.last_seen: float | None = None
        self.cool = Cooldown(self.REEMIT_S)
        self.outages = 0
        self._silent = False

    def arm(self, now: float) -> None:
        """Start the heartbeat clock (live mode: grace period from startup)."""
        if self.last_seen is None:
            self.last_seen = now

    def sensor_seen(self, t: float) -> None:
        self.last_seen = t if self.last_seen is None else max(self.last_seen, t)
        self._silent = False

    def tick(self, now: float) -> list[Finding]:
        if not self.enabled or self.last_seen is None:
            return []
        silent = now - self.last_seen
        if silent < self.heartbeat_s:
            return []
        if not self._silent:
            self._silent = True
            self.outages += 1
        if not self.cool.allow("sensor-health", now):
            return []
        return [Finding(
            category="sensor-health", severity="high",
            title=f"Suricata silent for {int(silent)}s: sensor may be down or blind",
            basis="measured", key="sensor-health|suricata", ts=now, first_ts=self.last_seen + self.heartbeat_s,
            asset="sensor", src="", entity="",
            detections=[{"rule": "adfs:sensor-heartbeat", "msg": f"no eve.json record for {int(silent)}s "
                         f"(heartbeat {int(self.heartbeat_s)}s)", "count": 1}],
            features={"silent_s": round(silent, 1), "heartbeat_s": self.heartbeat_s,
                      "last_record_utc": iso(self.last_seen), "outages": self.outages},
            recommended=list(RECOMMENDED["sensor-health"]))]

    def snapshot(self) -> dict[str, Any]:
        return {"outages": self.outages}

    def restore(self, snap: dict[str, Any]) -> None:
        self.outages = int(snap.get("outages", 0))
