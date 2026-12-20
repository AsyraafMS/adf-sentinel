"""Time-window scoring: time-to-detect, alert mix by category/severity, and suppressions."""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any

from adf_sentinel.config import Config
from adf_sentinel.model import TimeParseError, iso, parse_ts


def _default_alerts_path(cfg: Config) -> str:
    for ch in cfg.notify:
        if ch.enabled and ch.type == "file" and ch.path:
            return ch.path
    for ch in cfg.notify:
        if ch.type == "file" and ch.path:
            return ch.path
    return os.path.join(cfg.state_dir, "alerts.jsonl")


def _alert_ts(alert: dict[str, Any]) -> float | None:
    for key in ("created_utc", "last_utc", "first_utc"):
        raw = alert.get(key)
        if raw:
            try:
                return parse_ts(raw)
            except TimeParseError:
                continue
    return None


def _iter_jsonl(path: str) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    malformed = 0
    if not path or not os.path.exists(path):
        return rows, malformed
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except ValueError:
                malformed += 1
                continue
            if isinstance(obj, dict):
                rows.append(obj)
            else:
                malformed += 1
    return rows, malformed


def score_window(cfg: Config, since_iso: str, until_iso: str, *,
                 alerts_path: str | None = None,
                 decisions_path: str | None = None) -> dict[str, Any]:
    """Compute time-to-detect and alert mix over ``[since_iso, until_iso]``."""
    try:
        since_ts = parse_ts(since_iso)
    except TimeParseError as exc:
        raise ValueError(f"invalid --since timestamp: {exc}") from None
    try:
        until_ts = parse_ts(until_iso)
    except TimeParseError as exc:
        raise ValueError(f"invalid --until timestamp: {exc}") from None
    if until_ts < since_ts:
        raise ValueError("--until must be >= --since")

    a_path = alerts_path if alerts_path is not None else _default_alerts_path(cfg)
    d_path = decisions_path if decisions_path is not None else os.path.join(cfg.state_dir, "decisions.jsonl")

    raw_alerts, malformed_alerts = _iter_jsonl(a_path)
    window_alerts: list[tuple[float, dict[str, Any]]] = []
    for alert in raw_alerts:
        ts = _alert_ts(alert)
        if ts is not None and since_ts <= ts <= until_ts:
            window_alerts.append((ts, alert))
    window_alerts.sort(key=lambda item: item[0])

    by_category: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_type: Counter[str] = Counter()
    first_by_cat: dict[str, float] = {}
    for ts, alert in window_alerts:
        cat = str(alert.get("category", "unknown"))
        sev = str(alert.get("severity", "info"))
        atype = str(alert.get("type", "new"))
        by_category[cat] += 1
        by_severity[sev] += 1
        by_type[atype] += 1
        if cat not in first_by_cat:
            first_by_cat[cat] = ts

    first_alert: dict[str, Any] | None = None
    ttd_s: float | None = None
    if window_alerts:
        first_ts, fa = window_alerts[0]
        ttd_s = round(first_ts - since_ts, 3)
        first_alert = {
            "id": fa.get("id", ""),
            "category": fa.get("category", ""),
            "severity": fa.get("severity", ""),
            "type": fa.get("type", ""),
            "created_utc": fa.get("created_utc", iso(first_ts)),
            "title": fa.get("title", ""),
        }

    # Suppression counts from decisions.jsonl if present; otherwise fall back to alert counters.
    suppressed = 0
    suppressed_by_reason: Counter[str] = Counter()
    decisions_used = False
    if d_path and os.path.exists(d_path):
        raw_decisions, _ = _iter_jsonl(d_path)
        decisions_used = True
        for rec in raw_decisions:
            if rec.get("kind") != "decision" or rec.get("decision") != "suppress":
                continue
            raw_t = rec.get("event_utc") or rec.get("logged_utc")
            if not raw_t:
                continue
            try:
                ts = parse_ts(raw_t)
            except TimeParseError:
                continue
            if since_ts <= ts <= until_ts:
                suppressed += 1
                suppressed_by_reason[str(rec.get("reason", "unknown"))] += 1
    else:
        for _, alert in window_alerts:
            suppressed += int(alert.get("suppressed_before", 0) or 0)

    return {
        "since_utc": iso(since_ts),
        "until_utc": iso(until_ts),
        "alerts_path": a_path,
        "alerts_file_exists": bool(a_path and os.path.exists(a_path)),
        "total_alerts": len(window_alerts),
        "malformed_lines": malformed_alerts,
        "first_alert": first_alert,
        "time_to_detect_s": ttd_s,
        "time_to_detect_by_category_s": {
            cat: round(ts - since_ts, 3) for cat, ts in sorted(first_by_cat.items())
        },
        "by_category": dict(by_category),
        "by_severity": dict(by_severity),
        "by_type": dict(by_type),
        "suppressed": suppressed,
        "suppressed_by_reason": dict(suppressed_by_reason),
        "suppressed_source": "decisions.jsonl" if decisions_used else "alerts.suppressed_before",
    }
