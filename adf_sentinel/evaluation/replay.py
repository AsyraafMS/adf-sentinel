"""Deterministic offline replay over saved access logs and/or Suricata eve.json files.

Auto-detects per line whether a record is Suricata ``eve.json`` (contains ``"event_type"``)
or an access log, so homogeneous files and mixed scenario logs both work cleanly. Alert
``created_utc`` and alert ``id`` are derived purely from event timestamps, so replaying the
same input twice produces identical alerts.
"""

from __future__ import annotations

import gzip
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, TextIO

from adf_sentinel.config import AccessLogCfg, Config
from adf_sentinel.detectors.base import AnyEvent
from adf_sentinel.engine import Engine
from adf_sentinel.entity import TrustedProxies
from adf_sentinel.ingest.parsers import AccessLogParser, EveParser, ParseError, looks_like_eve
from adf_sentinel.model import iso
from adf_sentinel.notify.channels import HttpPoster, Outbox, build_channels
from adf_sentinel.policy import DecisionLog


@dataclass
class ReplayResult:
    """Outcome of replaying one or more log sources."""

    files: list[str]
    events: int
    liveness_events: int
    malformed: int
    late_dropped: int
    findings: int
    suppressed: int
    by_category: dict[str, int]
    by_severity: dict[str, int]
    first_event_utc: str
    last_event_utc: str
    alerts: list[dict[str, Any]] = field(default_factory=list)
    allowlisted: int = 0
    allowlist: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "files": self.files,
            "events": self.events,
            "liveness_events": self.liveness_events,
            "malformed": self.malformed,
            "late_dropped": self.late_dropped,
            "findings": self.findings,
            "alerts": len(self.alerts),
            "suppressed": self.suppressed,
            "allowlisted": self.allowlisted,
            "by_category": self.by_category,
            "by_severity": self.by_severity,
            "first_event_utc": self.first_event_utc,
            "last_event_utc": self.last_event_utc,
        }
        if self.allowlist:
            out["allowlist"] = self.allowlist
        return out


def _access_parser_for(cfg: Config, proxies: TrustedProxies) -> AccessLogParser:
    if cfg.access_logs:
        return AccessLogParser(cfg.access_logs[0], proxies)
    default_asset = cfg.assets[0].name if cfg.assets else "app"
    fallback = AccessLogCfg(name="replay", path="", format="nginx-json", asset=default_asset)
    return AccessLogParser(fallback, proxies)


def _open_text_lines(path: str) -> Iterable[str]:
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            yield from fh
    else:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            yield from fh


def replay_lines(cfg: Config, lines: Iterable[str], *, notify: bool = False,
                 files: list[str] | None = None,
                 poster: HttpPoster | None = None,
                 stdout_stream: TextIO | None = None) -> ReplayResult:
    """Replay an iterable of raw JSON lines in order under the event-time clock."""
    proxies = TrustedProxies(cfg.sensor["trusted_proxies"])
    access_parser = _access_parser_for(cfg, proxies)
    eve_parser = EveParser(cfg, proxies, name="eve")

    decision_log: DecisionLog
    outbox: Outbox | None
    if notify:
        os.makedirs(cfg.state_dir, exist_ok=True)
        decision_log = DecisionLog(os.path.join(cfg.state_dir, "decisions.jsonl"))
        outbox = Outbox(build_channels(cfg.notify, poster=poster, stdout_stream=stdout_stream),
                        decision_log)
    else:
        decision_log = DecisionLog(None)
        outbox = None

    engine = Engine(cfg, decision_log=decision_log, outbox=outbox)
    alerts: list[dict[str, Any]] = []
    try:
        for line in lines:
            if not line or not line.strip():
                continue
            try:
                ev: AnyEvent = eve_parser.parse(line) if looks_like_eve(line) else access_parser.parse(line)
            except ParseError:
                engine.malformed += 1
                continue
            alerts.extend(engine.process_event(ev, replay=True))
            if engine.health is not None and engine.health.enabled and engine.health.last_seen is not None:
                now_ev = engine.clock.now()
                if now_ev is not None:
                    alerts.extend(engine.tick(now_ev, replay=True))
    finally:
        if outbox is not None:
            outbox.close()

    return ReplayResult(
        files=list(files or []),
        events=engine.events,
        liveness_events=engine.liveness_events,
        malformed=engine.malformed,
        late_dropped=engine.clock.late_dropped,
        findings=engine.findings,
        suppressed=engine.suppress,
        by_category=dict(engine.by_category),
        by_severity=dict(engine.by_severity),
        first_event_utc=iso(engine.first_event_ts),
        last_event_utc=iso(engine.last_event_ts),
        alerts=alerts,
        allowlisted=engine.allowlisted,
        allowlist=engine.allowlist_status(),
    )


def replay_files(cfg: Config, paths: list[str], *, notify: bool = True,
                 poster: HttpPoster | None = None,
                 stdout_stream: TextIO | None = None) -> ReplayResult:
    """Replay one file (preserving exact line order) or merge multiple files by timestamp."""
    if not paths:
        return replay_lines(cfg, (), notify=notify, files=[], poster=poster, stdout_stream=stdout_stream)
    if len(paths) == 1:
        return replay_lines(cfg, _open_text_lines(paths[0]), notify=notify, files=paths,
                            poster=poster, stdout_stream=stdout_stream)

    # Multiple files: parse each and merge stably in event-time order.
    proxies = TrustedProxies(cfg.sensor["trusted_proxies"])
    access_parser = _access_parser_for(cfg, proxies)
    eve_parser = EveParser(cfg, proxies, name="eve")

    decision_log: DecisionLog
    outbox: Outbox | None
    if notify:
        os.makedirs(cfg.state_dir, exist_ok=True)
        decision_log = DecisionLog(os.path.join(cfg.state_dir, "decisions.jsonl"))
        outbox = Outbox(build_channels(cfg.notify, poster=poster, stdout_stream=stdout_stream),
                        decision_log)
    else:
        decision_log = DecisionLog(None)
        outbox = None

    engine = Engine(cfg, decision_log=decision_log, outbox=outbox)
    parsed: list[tuple[float, int, AnyEvent]] = []
    seq = 0
    for path in paths:
        for line in _open_text_lines(path):
            if not line or not line.strip():
                continue
            try:
                ev: AnyEvent = eve_parser.parse(line) if looks_like_eve(line) else access_parser.parse(line)
            except ParseError:
                engine.malformed += 1
                continue
            parsed.append((ev.ts, seq, ev))
            seq += 1

    parsed.sort(key=lambda item: (item[0], item[1]))
    alerts: list[dict[str, Any]] = []
    try:
        for _, _, ev in parsed:
            alerts.extend(engine.process_event(ev, replay=True))
            if engine.health is not None and engine.health.enabled and engine.health.last_seen is not None:
                now_ev = engine.clock.now()
                if now_ev is not None:
                    alerts.extend(engine.tick(now_ev, replay=True))
    finally:
        if outbox is not None:
            outbox.close()

    return ReplayResult(
        files=list(paths),
        events=engine.events,
        liveness_events=engine.liveness_events,
        malformed=engine.malformed,
        late_dropped=engine.clock.late_dropped,
        findings=engine.findings,
        suppressed=engine.suppress,
        by_category=dict(engine.by_category),
        by_severity=dict(engine.by_severity),
        first_event_utc=iso(engine.first_event_ts),
        last_event_utc=iso(engine.last_event_ts),
        alerts=alerts,
        allowlisted=engine.allowlisted,
        allowlist=engine.allowlist_status(),
    )
