"""Event-time clock: per-input watermarks and allowed lateness.

Detectors never look at the wall clock. Each input keeps a watermark (the maximum event
timestamp seen on it); an event older than ``watermark - allowed_lateness_s`` is dropped
and counted as ``late_dropped``. The engine-wide "now" is the maximum watermark over all
inputs and drives window pruning.
"""

from __future__ import annotations

from typing import Any


class EventClock:
    """Tracks watermarks per input and decides whether an event is admissible."""

    def __init__(self, allowed_lateness_s: float = 5.0):
        self.allowed_lateness_s = float(allowed_lateness_s)
        self.watermarks: dict[str, float] = {}
        self.late_dropped = 0
        self.late_by_input: dict[str, int] = {}

    def admit(self, input_name: str, ts: float) -> bool:
        """Advance the input's watermark; return False (and count) if *ts* is too late."""
        wm = self.watermarks.get(input_name)
        if wm is not None and ts < wm - self.allowed_lateness_s:
            self.late_dropped += 1
            self.late_by_input[input_name] = self.late_by_input.get(input_name, 0) + 1
            return False
        if wm is None or ts > wm:
            self.watermarks[input_name] = ts
        return True

    def now(self) -> float | None:
        """Engine-wide event time: the maximum watermark, or None before any event."""
        return max(self.watermarks.values()) if self.watermarks else None

    def watermark(self, input_name: str) -> float | None:
        return self.watermarks.get(input_name)

    def snapshot(self) -> dict[str, Any]:
        return {"watermarks": dict(self.watermarks), "late_dropped": self.late_dropped,
                "late_by_input": dict(self.late_by_input)}

    def restore(self, snap: dict[str, Any]) -> None:
        self.watermarks = {str(k): float(v) for k, v in snap.get("watermarks", {}).items()}
        self.late_dropped = int(snap.get("late_dropped", 0))
        self.late_by_input = {str(k): int(v) for k, v in snap.get("late_by_input", {}).items()}
