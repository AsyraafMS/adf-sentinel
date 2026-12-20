"""Data loading and aggregation helpers for the ADF Sentinel trends dashboard.

Reads configured alert JSONL files, ``state_dir/decisions.jsonl`` and
``state_dir/status.json`` on demand per request (tolerating missing, empty,
malformed, oversized, or unknown-schema inputs without raising).
"""

from __future__ import annotations

import json
import math
import os
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any, Sequence

from adf_sentinel import ALERT_SCHEMA
from adf_sentinel.config import Config
from adf_sentinel.model import MAX_STR, TimeParseError, iso, parse_ts, sanitise, sanitise_tree
from adf_sentinel.redact import redact

MAX_LINES_PER_FILE = 50_000
MAX_LINE_BYTES = 1_048_576
MAX_TIMESERIES_POINTS = 500
MAX_LIMIT = 1000

BUCKET_SECONDS: dict[str, int] = {"hour": 3600, "day": 86400}
TOP_DIMS = frozenset({"source", "asset", "category"})


class BadRequestError(ValueError):
    """Raised when an HTTP query parameter is invalid (mapped to HTTP 400)."""


def collect_alert_paths(cfg: Config, extra_alerts: Sequence[str] | None = None) -> list[str]:
    """Collect deduplicated alert JSONL paths from enabled ``file`` channels plus CLI extras."""
    paths: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        if not raw:
            return
        norm = os.path.normpath(os.path.expanduser(raw))
        key = os.path.abspath(norm)
        if key not in seen:
            seen.add(key)
            paths.append(norm)

    for ch in cfg.notify:
        if ch.enabled and ch.type == "file" and ch.path:
            _add(ch.path)
    for extra in extra_alerts or ():
        _add(extra)
    return paths


# --------------------------------------------------------------- time / queries

def _valid_epoch(ts: float) -> bool:
    if not math.isfinite(ts) or ts < 0:
        return False
    try:
        datetime.fromtimestamp(ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return False
    return True


def parse_query_ts(raw: str | None, name: str) -> float | None:
    """Parse an optional ISO-8601 or epoch-seconds query parameter."""
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        ts = parse_ts(text)
    except TimeParseError as exc:
        raise BadRequestError(f"invalid {name} timestamp: {exc}") from None
    if not _valid_epoch(ts):
        raise BadRequestError(f"invalid {name} timestamp: out of range")
    return ts


def parse_range(since_raw: str | None, until_raw: str | None) -> tuple[float | None, float | None]:
    """Parse and validate an optional ``(since, until)`` query range."""
    since_ts = parse_query_ts(since_raw, "since")
    until_ts = parse_query_ts(until_raw, "until")
    if since_ts is not None and until_ts is not None and until_ts < since_ts:
        raise BadRequestError("until must be >= since")
    return since_ts, until_ts


def parse_limit(raw: str | None, default: int) -> int:
    """Parse and clamp a positive integer ``limit`` query parameter."""
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        raise BadRequestError("limit must be a positive integer") from None
    if val <= 0:
        raise BadRequestError("limit must be a positive integer")
    return min(val, MAX_LIMIT)


def _in_range(ts: float, since_ts: float | None, until_ts: float | None) -> bool:
    if since_ts is not None and ts < since_ts:
        return False
    if until_ts is not None and ts > until_ts:
        return False
    return True


# ------------------------------------------------------------------ file loading

def _read_tail_lines(path: str, max_lines: int = MAX_LINES_PER_FILE) -> list[str] | None:
    """Return up to the last *max_lines* lines of *path*, or None if missing/unreadable."""
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return list(deque(fh, maxlen=max_lines))
    except OSError:
        return None


def _alert_ts(obj: dict[str, Any]) -> float | None:
    for key in ("created_utc", "last_utc", "first_utc"):
        raw = obj.get(key)
        if raw is not None and raw != "":
            try:
                ts = parse_ts(raw)
            except TimeParseError:
                continue
            if _valid_epoch(ts):
                return ts
    return None


def load_alert_file(
    path: str,
    *,
    max_lines: int = MAX_LINES_PER_FILE,
) -> tuple[list[tuple[float, dict[str, Any]]], int]:
    """Load valid ``adfs.alert/v1`` records from *path*; return ``(records, bad_lines)``."""
    lines = _read_tail_lines(path, max_lines=max_lines)
    if lines is None:
        return [], 0
    records: list[tuple[float, dict[str, Any]]] = []
    bad_lines = 0
    for line in lines:
        text = line.strip()
        if not text:
            continue
        if len(text) > MAX_LINE_BYTES:
            bad_lines += 1
            continue
        try:
            obj = json.loads(text)
        except ValueError:
            bad_lines += 1
            continue
        if not isinstance(obj, dict):
            bad_lines += 1
            continue
        schema = obj.get("schema")
        if schema is not None and schema != ALERT_SCHEMA:
            bad_lines += 1
            continue
        if schema is None and not (
            isinstance(obj.get("category"), str) or isinstance(obj.get("severity"), str)
        ):
            bad_lines += 1
            continue
        ts = _alert_ts(obj)
        if ts is None:
            bad_lines += 1
            continue
        records.append((ts, obj))
    return records, bad_lines


def load_alerts(
    paths: Sequence[str],
    *,
    max_lines: int = MAX_LINES_PER_FILE,
) -> tuple[list[tuple[float, int, dict[str, Any]]], list[dict[str, Any]]]:
    """Load alerts from all *paths*, returning ``([(ts, seq, alert), ...], file_stats)``."""
    all_alerts: list[tuple[float, int, dict[str, Any]]] = []
    file_stats: list[dict[str, Any]] = []
    seq = 0
    for path in paths:
        recs, bad = load_alert_file(path, max_lines=max_lines)
        file_stats.append({
            "path": sanitise(path, MAX_STR),
            "alerts": len(recs),
            "bad_lines": bad,
        })
        for ts, obj in recs:
            all_alerts.append((ts, seq, obj))
            seq += 1
    return all_alerts, file_stats


def load_decisions(
    path: str | None,
    *,
    max_lines: int = MAX_LINES_PER_FILE,
) -> tuple[list[tuple[float, dict[str, Any]]], bool]:
    """Load suppression decision records from ``decisions.jsonl``; return ``(records, exists)``."""
    if not path:
        return [], False
    lines = _read_tail_lines(path, max_lines=max_lines)
    if lines is None:
        return [], False
    out: list[tuple[float, dict[str, Any]]] = []
    for line in lines:
        text = line.strip()
        if not text or len(text) > MAX_LINE_BYTES:
            continue
        try:
            obj = json.loads(text)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("kind") != "decision" or obj.get("decision") != "suppress":
            continue
        raw_t = obj.get("event_utc") or obj.get("logged_utc")
        if raw_t is None or raw_t == "":
            continue
        try:
            ts = parse_ts(raw_t)
        except TimeParseError:
            continue
        if _valid_epoch(ts):
            out.append((ts, obj))
    return out, True


def load_status(path: str | None) -> dict[str, Any]:
    """Load ``status.json`` if present and valid; otherwise return ``{}``."""
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(MAX_LINE_BYTES)
        data = json.loads(raw)
    except (OSError, ValueError):
        return {}
    return sanitise_tree(data) if isinstance(data, dict) else {}


# -------------------------------------------------------------- field extractors

def _alert_severity(alert: dict[str, Any]) -> str:
    raw = alert.get("severity")
    return sanitise(raw.strip().lower(), 32) if isinstance(raw, str) and raw.strip() else "info"


def _alert_category(alert: dict[str, Any]) -> str:
    raw = alert.get("category")
    return sanitise(raw.strip(), 64) if isinstance(raw, str) and raw.strip() else "unknown"


def _alert_title(alert: dict[str, Any]) -> str:
    return sanitise(redact(str(alert.get("title") or "")), MAX_STR)


def _alert_id(alert: dict[str, Any]) -> str:
    return sanitise(str(alert.get("id") or ""), 64)


def _alert_asset(alert: dict[str, Any]) -> str:
    raw = alert.get("asset")
    if isinstance(raw, dict):
        return sanitise(str(raw.get("name") or ""), 128)
    return sanitise(raw, 128) if isinstance(raw, str) else ""


def _alert_source(alert: dict[str, Any]) -> str:
    raw = alert.get("source")
    if isinstance(raw, dict):
        return sanitise(str(raw.get("ip") or raw.get("entity") or ""), 128)
    return sanitise(raw, 128) if isinstance(raw, str) else ""


def _alert_created_utc(ts: float, alert: dict[str, Any]) -> str:
    raw = alert.get("created_utc")
    if isinstance(raw, str) and raw.strip():
        try:
            if _valid_epoch(parse_ts(raw)):
                return sanitise(raw.strip(), 64)
        except TimeParseError:
            pass
    return iso(ts)


def _opt_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _opt_int(val: Any) -> int | None:
    return None if isinstance(val, bool) or not isinstance(val, int) else val


def _opt_str(val: Any) -> str | None:
    return sanitise(val, 128) if isinstance(val, str) else None


def _opt_str_list(val: Any) -> list[str] | None:
    if not isinstance(val, list):
        return None
    return [sanitise(str(x), 100) for x in val[:100]]


def _filter_alerts(
    alerts: list[tuple[float, int, dict[str, Any]]],
    since_ts: float | None,
    until_ts: float | None,
) -> list[tuple[float, int, dict[str, Any]]]:
    if since_ts is None and until_ts is None:
        return alerts
    return [row for row in alerts if _in_range(row[0], since_ts, until_ts)]


def _floor_bucket(ts: float, step: int) -> int:
    return int(ts // step) * step


# ------------------------------------------------------------------ aggregations

def build_summary(
    alert_paths: Sequence[str],
    decisions_path: str | None = None,
    status_path: str | None = None,
    *,
    since_ts: float | None = None,
    until_ts: float | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> dict[str, Any]:
    """Aggregate summary counters, suppressions, status, and file diagnostics."""
    all_alerts, file_stats = load_alerts(alert_paths, max_lines=max_lines)
    in_range = _filter_alerts(all_alerts, since_ts, until_ts)

    by_severity: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    sources: set[str] = set()
    last_ts: float | None = None

    for ts, _seq, alert in in_range:
        by_severity[_alert_severity(alert)] += 1
        by_category[_alert_category(alert)] += 1
        src = _alert_source(alert)
        if src:
            sources.add(src)
        if last_ts is None or ts > last_ts:
            last_ts = ts

    suppressed = 0
    suppressed_reasons: Counter[str] = Counter()
    decisions, has_decisions = load_decisions(decisions_path, max_lines=max_lines)
    if has_decisions:
        for ts, rec in decisions:
            if _in_range(ts, since_ts, until_ts):
                suppressed += 1
                suppressed_reasons[sanitise(str(rec.get("reason") or "unknown"), 200)] += 1
    else:
        for _ts, _seq, alert in in_range:
            sb = alert.get("suppressed_before")
            if isinstance(sb, int) and not isinstance(sb, bool) and sb > 0:
                suppressed += sb

    return {
        "totals": {
            "alerts": len(in_range),
            "by_severity": dict(by_severity),
            "by_category": dict(by_category),
            "suppressed": suppressed,
            "suppressed_reasons": dict(suppressed_reasons),
            "active_sources": len(sources),
            "last_alert_utc": iso(last_ts) if last_ts is not None else None,
        },
        "range": {
            "since": iso(since_ts) if since_ts is not None else None,
            "until": iso(until_ts) if until_ts is not None else None,
        },
        "status": load_status(status_path),
        "files": file_stats,
    }


def build_timeseries(
    alert_paths: Sequence[str],
    *,
    bucket: str = "hour",
    since_ts: float | None = None,
    until_ts: float | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> dict[str, Any]:
    """Bucket alerts by hour or day with zero-filling, capped at 500 points."""
    if bucket not in BUCKET_SECONDS:
        raise BadRequestError("bucket must be 'hour' or 'day'")
    all_alerts, _ = load_alerts(alert_paths, max_lines=max_lines)
    in_range = _filter_alerts(all_alerts, since_ts, until_ts)
    if not in_range:
        return {"bucket": bucket, "points": []}

    first_ts = min(row[0] for row in in_range)
    last_ts = max(row[0] for row in in_range)

    eff_bucket = bucket
    step = BUCKET_SECONDS[eff_bucket]
    start_b = _floor_bucket(first_ts, step)
    end_b = _floor_bucket(last_ts, step)
    n_buckets = (end_b - start_b) // step + 1

    if n_buckets > MAX_TIMESERIES_POINTS and eff_bucket == "hour":
        eff_bucket = "day"
        step = BUCKET_SECONDS[eff_bucket]
        start_b = _floor_bucket(first_ts, step)
        end_b = _floor_bucket(last_ts, step)
        n_buckets = (end_b - start_b) // step + 1

    if n_buckets > MAX_TIMESERIES_POINTS:
        start_b = end_b - (MAX_TIMESERIES_POINTS - 1) * step

    totals: Counter[int] = Counter()
    sev_by_b: dict[int, Counter[str]] = {}
    cat_by_b: dict[int, Counter[str]] = {}
    for ts, _seq, alert in in_range:
        b = _floor_bucket(ts, step)
        if b < start_b or b > end_b:
            continue
        totals[b] += 1
        sev_by_b.setdefault(b, Counter())[_alert_severity(alert)] += 1
        cat_by_b.setdefault(b, Counter())[_alert_category(alert)] += 1

    points = [
        {
            "t": iso(float(b)),
            "total": totals.get(b, 0),
            "by_severity": dict(sev_by_b.get(b, ())),
            "by_category": dict(cat_by_b.get(b, ())),
        }
        for b in range(start_b, end_b + 1, step)
    ]
    return {"bucket": eff_bucket, "points": points}


def build_top(
    alert_paths: Sequence[str],
    *,
    dim: str = "source",
    limit: int = 10,
    since_ts: float | None = None,
    until_ts: float | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> list[dict[str, Any]]:
    """Return the top *limit* values for *dim* (``source`` | ``asset`` | ``category``)."""
    if dim not in TOP_DIMS:
        raise BadRequestError("dim must be 'source', 'asset', or 'category'")
    if limit <= 0:
        raise BadRequestError("limit must be a positive integer")
    cap = min(limit, MAX_LIMIT)

    all_alerts, _ = load_alerts(alert_paths, max_lines=max_lines)
    in_range = _filter_alerts(all_alerts, since_ts, until_ts)

    counts: Counter[str] = Counter()
    for _ts, _seq, alert in in_range:
        val = (
            _alert_source(alert) if dim == "source"
            else _alert_asset(alert) if dim == "asset"
            else _alert_category(alert)
        )
        if val:
            counts[val] += 1

    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:cap]
    return [{"name": name, "count": count} for name, count in ranked]


def build_campaigns(
    alert_paths: Sequence[str],
    *,
    since_ts: float | None = None,
    until_ts: float | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> list[dict[str, Any]]:
    """Return chronological campaign alert rows with confidence/episode/stage features."""
    all_alerts, _ = load_alerts(alert_paths, max_lines=max_lines)
    in_range = _filter_alerts(all_alerts, since_ts, until_ts)
    campaigns = [row for row in in_range if _alert_category(row[2]) == "campaign"]
    campaigns.sort(key=lambda row: (row[0], row[1]))

    rows: list[dict[str, Any]] = []
    for ts, _seq, alert in campaigns:
        feats = alert.get("features") if isinstance(alert.get("features"), dict) else {}
        rows.append({
            "created_utc": _alert_created_utc(ts, alert),
            "severity": _alert_severity(alert),
            "title": _alert_title(alert),
            "source": _alert_source(alert),
            "asset": _alert_asset(alert),
            "confidence": _opt_float(feats.get("confidence")),
            "episodes": _opt_int(feats.get("episodes")),
            "attack_episodes": _opt_int(feats.get("attack_episodes")),
            "tools": _opt_str_list(feats.get("tools")),
            "stages": _opt_str_list(feats.get("stages")),
            "adaptation": _opt_float(feats.get("adaptation")),
            "variant": _opt_str(feats.get("variant")),
        })
    return rows


def build_alerts(
    alert_paths: Sequence[str],
    *,
    limit: int = 50,
    since_ts: float | None = None,
    until_ts: float | None = None,
    category: str | None = None,
    severity: str | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> list[dict[str, Any]]:
    """Return the most recent *limit* alerts (newest first) trimmed for table display."""
    if limit <= 0:
        raise BadRequestError("limit must be a positive integer")
    cap = min(limit, MAX_LIMIT)

    all_alerts, _ = load_alerts(alert_paths, max_lines=max_lines)
    in_range = _filter_alerts(all_alerts, since_ts, until_ts)

    cat_filter = category.strip() if isinstance(category, str) and category.strip() else None
    sev_filter = severity.strip().lower() if isinstance(severity, str) and severity.strip() else None

    filtered: list[tuple[float, int, dict[str, Any]]] = []
    for ts, seq, alert in in_range:
        if cat_filter is not None and _alert_category(alert) != cat_filter:
            continue
        if sev_filter is not None and _alert_severity(alert) != sev_filter:
            continue
        filtered.append((ts, seq, alert))

    filtered.sort(key=lambda row: (row[0], row[1]), reverse=True)
    return [
        {
            "created_utc": _alert_created_utc(ts, alert),
            "severity": _alert_severity(alert),
            "category": _alert_category(alert),
            "title": _alert_title(alert),
            "source": _alert_source(alert),
            "asset": _alert_asset(alert),
            "id": _alert_id(alert),
        }
        for ts, _seq, alert in filtered[:cap]
    ]
