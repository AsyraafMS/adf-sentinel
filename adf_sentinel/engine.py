"""Runtime engine: connects ingestion, event-time clock, detectors, policy and outbox.

Used by live following (:func:`run_live`), offline :mod:`adf_sentinel.evaluation.replay`,
and the scenario runner (:mod:`adf_sentinel.evaluation.metrics`) so live and offline runs
execute the exact same detection and policy logic.
"""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from collections import Counter
from typing import Any, TextIO

from adf_sentinel.allowlist import Allowlist
from adf_sentinel.clock import EventClock
from adf_sentinel.config import Config
from adf_sentinel.detectors import Detector, build_detectors
from adf_sentinel.detectors.base import AnyEvent
from adf_sentinel.detectors.fingerprint import UATable
from adf_sentinel.detectors.health import HealthDetector
from adf_sentinel.entity import TrustedProxies
from adf_sentinel.ingest.parsers import AccessLogParser, EveParser, ParseError
from adf_sentinel.ingest.tail import FileFollower
from adf_sentinel.model import AlertEvent, Event, Finding, LivenessEvent, iso, sanitise_tree
from adf_sentinel.notify.channels import HttpPoster, Outbox, build_channels
from adf_sentinel.policy import DecisionLog, Policy

CHECKPOINT_VERSION = 1


def _atomic_write_json(path: str, data: dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(sanitise_tree(data), fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


class Engine:
    """Stateful detection-and-policy pipeline."""

    PRUNE_EVERY_EVENTS = 500
    PRUNE_EVERY_S = 60.0

    def __init__(self, cfg: Config, *, decision_log: DecisionLog | None = None,
                 outbox: Outbox | None = None, ua: UATable | None = None):
        self.cfg = cfg
        self.ua = ua if ua is not None else UATable()
        self.clock = EventClock(cfg.engine["allowed_lateness_s"])
        self.detectors: list[Detector] = build_detectors(cfg, self.ua)
        self.health: HealthDetector | None = next(
            (d for d in self.detectors if isinstance(d, HealthDetector)), None)
        self.allowlist = Allowlist.from_config(cfg)
        self.policy = Policy(cfg)
        self.decision_log = decision_log if decision_log is not None else DecisionLog(None)
        self.outbox = outbox

        self.events = 0
        self.liveness_events = 0
        self.malformed = 0
        self.findings = 0
        self.notify = 0
        self.suppress = 0
        self.allowlisted = 0
        self.allowlist_matches: Counter[str] = Counter()
        self.by_category: Counter[str] = Counter()
        self.by_severity: Counter[str] = Counter()
        self.first_event_ts: float | None = None
        self.last_event_ts: float | None = None
        self._since_prune = 0
        self._last_prune_ts: float | None = None

    def _handle_finding(self, f: Finding, *, replay: bool,
                        wall_now: float | None) -> dict[str, Any] | None:
        self.findings += 1
        matched = self.allowlist.match(f, f.ts)
        if matched is not None:
            self.allowlisted += 1
            self.allowlist_matches[matched] += 1
            self.suppress += 1
            self.decision_log.write({
                "kind": "decision",
                "decision": "suppress",
                "reason": f"allowlisted: {matched}",
                "key": f.key,
                "category": f.category,
                "severity": f.severity,
                "event_utc": iso(f.ts),
                "asset": f.asset,
                "source": f.src,
            })
            return None
        created_ts = f.ts if replay else (wall_now if wall_now is not None else time.time())
        decision = self.policy.decide(f, created_ts=created_ts)
        self.decision_log.write(decision.record())
        if decision.action == "notify" and decision.alert is not None:
            self.notify += 1
            self.by_category[f.category] += 1
            self.by_severity[f.severity] += 1
            if self.outbox is not None:
                self.outbox.submit(decision.alert)
            return decision.alert
        self.suppress += 1
        return None

    def process_event(self, ev: AnyEvent, *, replay: bool = False,
                      wall_now: float | None = None) -> list[dict[str, Any]]:
        """Process one normalised event; return any alerts emitted by policy."""
        if isinstance(ev, LivenessEvent):
            self.liveness_events += 1
            if self.health is not None:
                self.health.sensor_seen(ev.ts if replay else (wall_now if wall_now is not None else time.time()))
            self.clock.admit(ev.input or "eve", ev.ts)
            return []

        input_name = ev.input or "default"
        if not self.clock.admit(input_name, ev.ts):
            return []

        if isinstance(ev, Event) and not ev.tool and not ev.tool_class:
            ev.tool, ev.tool_class = self.ua.classify(ev.ua)

        if self.health is not None and (input_name == "eve" or isinstance(ev, AlertEvent)):
            self.health.sensor_seen(ev.ts if replay else (wall_now if wall_now is not None else time.time()))

        self.events += 1
        if self.first_event_ts is None or ev.ts < self.first_event_ts:
            self.first_event_ts = ev.ts
        if self.last_event_ts is None or ev.ts > self.last_event_ts:
            self.last_event_ts = ev.ts

        emitted: list[dict[str, Any]] = []
        for det in self.detectors:
            for finding in det.observe(ev):
                alert = self._handle_finding(finding, replay=replay, wall_now=wall_now)
                if alert is not None:
                    emitted.append(alert)

        self._since_prune += 1
        now = self.clock.now()
        if now is not None and (
            self._since_prune >= self.PRUNE_EVERY_EVENTS
            or self._last_prune_ts is None
            or now - self._last_prune_ts >= self.PRUNE_EVERY_S
        ):
            self._since_prune = 0
            self._last_prune_ts = now
            for det in self.detectors:
                det.prune(now)

        return emitted

    def tick(self, now: float, *, replay: bool = False) -> list[dict[str, Any]]:
        """Run periodic detector hooks (sensor heartbeat)."""
        emitted: list[dict[str, Any]] = []
        for det in self.detectors:
            for finding in det.tick(now):
                alert = self._handle_finding(finding, replay=replay, wall_now=now)
                if alert is not None:
                    emitted.append(alert)
        return emitted

    def allowlist_status(self) -> list[dict[str, Any]]:
        """Per-entry match counters in configuration order."""
        return [
            {"name": e.name, "matches": self.allowlist_matches.get(e.name, 0)}
            for e in self.allowlist.entries
        ]

    def status(self, *, now: float | None = None) -> dict[str, Any]:
        """Return a status snapshot suitable for ``state_dir/status.json``."""
        st: dict[str, Any] = {
            "updated_utc": iso(time.time() if now is None else now),
            "events": self.events,
            "liveness_events": self.liveness_events,
            "malformed": self.malformed,
            "findings": self.findings,
            "notify": self.notify,
            "suppress": self.suppress,
            "allowlisted": self.allowlisted,
            "late_dropped": self.clock.late_dropped,
            "by_category": dict(self.by_category),
            "by_severity": dict(self.by_severity),
            "watermarks": {k: iso(v) for k, v in self.clock.watermarks.items()},
            "outbox": self.outbox.stats() if self.outbox is not None else {},
        }
        if self.allowlist.entries:
            st["allowlist"] = self.allowlist_status()
        return st

    def checkpoint(self, followers: dict[str, FileFollower] | None = None) -> dict[str, Any]:
        """Serialise offsets, clock, detector windows and policy state."""
        return {
            "version": CHECKPOINT_VERSION,
            "saved_utc": iso(time.time()),
            "clock": self.clock.snapshot(),
            "policy": self.policy.snapshot(),
            "detectors": {d.name: d.snapshot() for d in self.detectors},
            "followers": {name: f.checkpoint() for name, f in (followers or {}).items()},
            "counters": {
                "events": self.events,
                "liveness_events": self.liveness_events,
                "malformed": self.malformed,
                "findings": self.findings,
                "notify": self.notify,
                "suppress": self.suppress,
                "allowlisted": self.allowlisted,
                "allowlist_matches": dict(self.allowlist_matches),
                "by_category": dict(self.by_category),
                "by_severity": dict(self.by_severity),
            },
        }

    def restore(self, snap: dict[str, Any],
                followers: dict[str, FileFollower] | None = None) -> None:
        """Restore state from a checkpoint dict (tolerant of missing fields)."""
        if not isinstance(snap, dict):
            return
        if isinstance(snap.get("clock"), dict):
            self.clock.restore(snap["clock"])
        if isinstance(snap.get("policy"), dict):
            self.policy.restore(snap["policy"])
        det_snaps = snap.get("detectors")
        if isinstance(det_snaps, dict):
            for det in self.detectors:
                if isinstance(det_snaps.get(det.name), dict):
                    det.restore(det_snaps[det.name])
        fol_snaps = snap.get("followers")
        if followers and isinstance(fol_snaps, dict):
            for name, fol in followers.items():
                if isinstance(fol_snaps.get(name), dict):
                    fol.restore(fol_snaps[name])
        counters = snap.get("counters")
        if isinstance(counters, dict):
            self.events = int(counters.get("events", 0))
            self.liveness_events = int(counters.get("liveness_events", 0))
            self.malformed = int(counters.get("malformed", 0))
            self.findings = int(counters.get("findings", 0))
            self.notify = int(counters.get("notify", 0))
            self.suppress = int(counters.get("suppress", 0))
            self.allowlisted = int(counters.get("allowlisted", 0))
            raw_al = counters.get("allowlist_matches", {})
            self.allowlist_matches = (
                Counter({str(k): int(v) for k, v in raw_al.items()})
                if isinstance(raw_al, dict)
                else Counter()
            )
            self.by_category = Counter({str(k): int(v) for k, v in counters.get("by_category", {}).items()})
            self.by_severity = Counter({str(k): int(v) for k, v in counters.get("by_severity", {}).items()})


def _load_checkpoint(path: str) -> dict[str, Any] | None:
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def run_live(cfg: Config, *, resume: bool = False, once: bool = False,
             stop_event: threading.Event | None = None,
             poster: HttpPoster | None = None,
             stdout_stream: TextIO | None = None) -> dict[str, Any]:
    """Follow configured files, run detectors/policy, deliver via outbox.

    With ``once=True``, drains everything currently available and exits cleanly.
    """
    state_dir = cfg.state_dir
    os.makedirs(state_dir, exist_ok=True)
    decisions_path = os.path.join(state_dir, "decisions.jsonl")
    status_path = os.path.join(state_dir, "status.json")
    checkpoint_path = os.path.join(state_dir, "checkpoint.json")

    proxies = TrustedProxies(cfg.sensor["trusted_proxies"])
    start_at = cfg.engine["start_at"]

    followers: dict[str, FileFollower] = {}
    parsers: dict[str, AccessLogParser | EveParser] = {}
    for log_cfg in cfg.access_logs:
        key = f"access:{log_cfg.name}"
        followers[key] = FileFollower(log_cfg.path, start_at=start_at)
        parsers[key] = AccessLogParser(log_cfg, proxies)
    eve_path = cfg.engine.get("eve_path") or ""
    if eve_path:
        followers["eve"] = FileFollower(eve_path, start_at=start_at)
        parsers["eve"] = EveParser(cfg, proxies, name="eve")

    decision_log = DecisionLog(decisions_path)
    channels = build_channels(cfg.notify, poster=poster, stdout_stream=stdout_stream)
    outbox = Outbox(channels, decision_log)
    engine = Engine(cfg, decision_log=decision_log, outbox=outbox)

    if resume or cfg.engine.get("resume"):
        snap = _load_checkpoint(checkpoint_path)
        if snap is not None:
            engine.restore(snap, followers)

    if engine.health is not None and engine.health.enabled:
        engine.health.arm(time.time())

    stop = stop_event if stop_event is not None else threading.Event()
    installed_signals: list[tuple[int, Any]] = []
    if not once and stop_event is None and threading.current_thread() is threading.main_thread():
        def _on_signal(_signum: int, _frame: Any) -> None:
            stop.set()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
                installed_signals.append((sig, prev))
            except (OSError, ValueError):
                pass

    poll_s = float(cfg.engine["poll_interval_s"])
    status_every_s = float(cfg.engine["status_every_s"])
    last_status = time.monotonic()

    def _poll_once(*, drain: bool) -> None:
        batch: list[AnyEvent] = []
        for name, fol in followers.items():
            lines = fol.drain() if drain else fol.poll()
            parser = parsers[name]
            for line in lines:
                if not line.strip():
                    continue
                try:
                    batch.append(parser.parse(line))
                except ParseError:
                    engine.malformed += 1
        batch.sort(key=lambda e: e.ts)
        now_wall = time.time()
        for ev in batch:
            engine.process_event(ev, replay=False, wall_now=now_wall)
        engine.tick(time.time(), replay=False)

    try:
        if once:
            _poll_once(drain=True)
        else:
            while not stop.is_set():
                _poll_once(drain=False)
                now_mono = time.monotonic()
                if now_mono - last_status >= status_every_s:
                    _atomic_write_json(status_path, engine.status())
                    _atomic_write_json(checkpoint_path, engine.checkpoint(followers))
                    last_status = now_mono
                stop.wait(poll_s)
    finally:
        outbox.close()
        final_status = engine.status()
        _atomic_write_json(status_path, final_status)
        _atomic_write_json(checkpoint_path, engine.checkpoint(followers))
        for fol in followers.values():
            fol.close()
        for sig, prev in installed_signals:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
    return final_status
