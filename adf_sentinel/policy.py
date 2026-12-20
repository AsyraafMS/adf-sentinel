"""Policy engine: the only component that decides whether a finding becomes an alert.

Deterministic given the sequence of findings (and the kill-switch file). Rules, in order:

1. ``allowed_actions`` is intersected with ``{"notify"}``; without ``notify`` nothing is sent.
2. Findings below ``min_severity`` are suppressed.
3. Dedupe per finding ``key``. A *group* lives while hits keep arriving within
   ``dedupe_window_s`` of the previous hit:

   * higher severity than the group's        -> ``update`` (group severity raised)
   * same/lower, last delivery >= reminder_s -> ``reminder``
   * same/lower otherwise                    -> suppressed (duplicate)
   * no live group                           -> ``new`` with a fresh id
4. Rolling hourly caps: critical alerts count only against ``max_critical_per_hour``;
   everything else against ``max_alerts_per_hour``. Capped -> suppressed ("hourly rate cap");
   the next delivered alert carries ``suppressed_before`` = how many were dropped.
5. Kill switch: if ``kill_switch_file`` exists, ``outbound`` is false — only local channels
   (file, stdout) deliver.

Every decision is appended to ``state_dir/decisions.jsonl`` by :class:`DecisionLog`.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

from adf_sentinel.config import Config
from adf_sentinel.model import Finding, alert_id, build_alert, iso, sanitise_tree, sev_rank

HOUR = 3600.0


class DecisionLog:
    """Thread-safe JSONL audit log. ``path=None`` keeps records in memory (tests)."""

    def __init__(self, path: str | None):
        self.path = path
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.write_errors = 0
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        rec = sanitise_tree({"logged_utc": iso(time.time()), **record})
        with self._lock:
            if self.path is None:
                self.records.append(rec)
                return
            try:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")
            except OSError:
                self.write_errors += 1


@dataclass
class Decision:
    action: str  # "notify" | "suppress"
    reason: str
    finding: Finding
    alert_type: str = ""
    alert: dict[str, Any] | None = None
    outbound: bool = True

    def record(self) -> dict[str, Any]:
        f = self.finding
        rec: dict[str, Any] = {
            "kind": "decision", "decision": self.action, "reason": self.reason, "key": f.key,
            "category": f.category, "severity": f.severity, "event_utc": iso(f.ts),
            "asset": f.asset, "source": f.src, "outbound": self.outbound,
        }
        if self.alert:
            rec["type"] = self.alert_type
            rec["alert_id"] = self.alert["id"]
        return rec


@dataclass
class _Group:
    first_ts: float
    last_hit: float
    last_sent: float
    severity: str
    hits: int = 1


class Policy:
    """Dedupe / update / reminder / caps / kill switch."""

    MAX_GROUPS = 100_000

    def __init__(self, cfg: Config):
        p = cfg.policy
        self.cfg = cfg
        self.allowed = "notify" in set(p["allowed_actions"]) & {"notify"}
        self.min_rank = sev_rank(p["min_severity"])
        self.dedupe_s = float(p["dedupe_window_s"])
        self.reminder_s = float(p["reminder_s"])
        self.max_per_hour = int(p["max_alerts_per_hour"])
        self.max_critical = int(p["max_critical_per_hour"])
        self.kill_switch_file = p["kill_switch_file"]
        self.groups: OrderedDict[str, _Group] = OrderedDict()
        self.sent: deque[float] = deque()
        self.sent_critical: deque[float] = deque()
        self.cap_dropped = 0

    def outbound(self) -> bool:
        """False while the kill-switch file exists."""
        return not (self.kill_switch_file and os.path.exists(self.kill_switch_file))

    def _capped(self, critical: bool, ts: float) -> bool:
        bucket = self.sent_critical if critical else self.sent
        limit = self.max_critical if critical else self.max_per_hour
        while bucket and bucket[0] <= ts - HOUR:
            bucket.popleft()
        return len(bucket) >= limit

    def _prune(self, ts: float) -> None:
        while self.groups:
            key, g = next(iter(self.groups.items()))
            if ts - g.last_hit > self.dedupe_s or len(self.groups) > self.MAX_GROUPS:
                del self.groups[key]
            else:
                break

    def decide(self, f: Finding, created_ts: float | None = None) -> Decision:
        """Decide what to do with *f*; on ``notify`` the returned Decision carries the alert."""
        outbound = self.outbound()
        if not self.allowed:
            return Decision("suppress", "notify not in allowed_actions", f, outbound=outbound)
        if sev_rank(f.severity) < self.min_rank:
            return Decision("suppress", "below min_severity", f, outbound=outbound)
        self._prune(f.ts)
        g = self.groups.get(f.key)
        if g is not None and f.ts - g.last_hit <= self.dedupe_s:
            g.last_hit = max(g.last_hit, f.ts)
            g.hits += 1
            self.groups.move_to_end(f.key)
            if sev_rank(f.severity) > sev_rank(g.severity):
                alert_type, reason = "update", f"severity raised {g.severity} -> {f.severity}"
            elif f.ts - g.last_sent >= self.reminder_s:
                alert_type, reason = "reminder", f"still active {int(f.ts - g.first_ts)}s after first alert"
            else:
                return Decision("suppress", "duplicate within dedupe window", f, outbound=outbound)
        else:
            g = None
            alert_type, reason = "new", "new finding"
        critical = f.severity == "critical"
        if self._capped(critical, f.ts):
            self.cap_dropped += 1
            return Decision("suppress", "hourly rate cap", f, outbound=outbound)
        # Commit.
        (self.sent_critical if critical else self.sent).append(f.ts)
        if g is None:
            if f.first_ts is not None and 0.0 <= f.ts - f.first_ts <= self.dedupe_s:
                first = f.first_ts
            else:
                first = f.ts
            g = _Group(first_ts=first, last_hit=f.ts, last_sent=f.ts, severity=f.severity)
            self.groups.pop(f.key, None)
            self.groups[f.key] = g
        else:
            g.last_sent = f.ts
            if sev_rank(f.severity) > sev_rank(g.severity):
                g.severity = f.severity
        suppressed_before, self.cap_dropped = self.cap_dropped, 0
        alert = build_alert(
            f, alert_type=alert_type, first_ts=g.first_ts, count=g.hits,
            created_ts=f.ts if created_ts is None else created_ts,
            asset_info=self.cfg.asset_info(f.asset), reason=reason, outbound=outbound,
            suppressed_before=suppressed_before)
        return Decision("notify", reason, f, alert_type=alert_type, alert=alert, outbound=outbound)

    def group_id(self, key: str) -> str | None:
        g = self.groups.get(key)
        return alert_id(key, iso(g.first_ts)) if g else None

    # --------------------------------------------------------------- persistence
    def snapshot(self) -> dict[str, Any]:
        return {
            "groups": {k: [g.first_ts, g.last_hit, g.last_sent, g.severity, g.hits]
                       for k, g in self.groups.items()},
            "sent": list(self.sent), "sent_critical": list(self.sent_critical),
            "cap_dropped": self.cap_dropped,
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.groups.clear()
        for k, v in snap.get("groups", {}).items():
            try:
                self.groups[str(k)] = _Group(float(v[0]), float(v[1]), float(v[2]), str(v[3]), int(v[4]))
            except (TypeError, ValueError, IndexError):
                continue
        self.sent = deque(float(x) for x in snap.get("sent", []))
        self.sent_critical = deque(float(x) for x in snap.get("sent_critical", []))
        self.cap_dropped = int(snap.get("cap_dropped", 0))
