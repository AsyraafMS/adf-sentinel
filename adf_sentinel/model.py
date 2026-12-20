"""Core data types: severities, normalised events, findings and the alert document.

Everything that leaves the process (alerts, decision records) passes through
:func:`sanitise_tree`, which strips control characters and caps string length;
attacker-controlled request text additionally passes through :mod:`adf_sentinel.redact`.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from adf_sentinel import ALERT_SCHEMA
from adf_sentinel.redact import redact

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
_SEV_RANK = {name: i for i, name in enumerate(SEVERITIES)}

MAX_STR = 500
MAX_EVIDENCE = 10
MAX_DETECTIONS = 20


def sev_rank(name: str) -> int:
    """Return the ordinal of a severity name (unknown names rank as ``info``)."""
    return _SEV_RANK.get(str(name).lower(), 0)


def is_severity(name: Any) -> bool:
    """True if *name* is one of the five severity names."""
    return isinstance(name, str) and name in _SEV_RANK


def max_severity(*names: str) -> str:
    """Return the highest of the given severity names."""
    return max(names, key=sev_rank) if names else "info"


# --------------------------------------------------------------------------- time

_MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1)}
_CLF_RE = re.compile(
    r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-]\d{4}|Z)?$")
_TZ_COMPACT_RE = re.compile(r"([+-]\d{2})(\d{2})$")


class TimeParseError(ValueError):
    """Raised when a timestamp cannot be interpreted."""


def parse_ts(value: Any) -> float:
    """Parse a log timestamp into UTC epoch seconds.

    Accepts ISO 8601 (``Z``, ``+08:00`` or ``+0800`` offsets, fractional seconds;
    naive values are taken as UTC), nginx ``$time_local`` (``15/Dec/2026:21:30:44 +0800``)
    and numeric epoch seconds or milliseconds (int, float or numeric string).
    """
    if isinstance(value, bool) or value is None:
        raise TimeParseError("missing timestamp")
    if isinstance(value, (int, float)):
        return _epoch(float(value))
    if not isinstance(value, str):
        raise TimeParseError(f"unsupported timestamp type {type(value).__name__}")
    text = value.strip()
    if not text:
        raise TimeParseError("empty timestamp")
    try:
        return _epoch(float(text))
    except ValueError:
        pass
    m = _CLF_RE.match(text)
    if m:
        day, mon, year, hh, mi, ss, frac, tz = m.groups()
        month = _MONTHS.get(mon.lower())
        if month is None:
            raise TimeParseError(f"bad month in {text!r}")
        offset = timedelta(0)
        if tz and tz != "Z":
            sign = -1 if tz[0] == "-" else 1
            offset = sign * timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5]))
        try:
            dt = datetime(int(year), month, int(day), int(hh), int(mi), int(ss),
                          tzinfo=timezone(offset))
        except ValueError as exc:
            raise TimeParseError(str(exc)) from None
        return dt.timestamp() + (float("0." + frac) if frac else 0.0)
    iso_text = text.replace(" ", "T", 1) if "T" not in text and " " in text else text
    if iso_text.endswith(("Z", "z")):
        iso_text = iso_text[:-1] + "+00:00"
    iso_text = _TZ_COMPACT_RE.sub(r"\1:\2", iso_text) if re.search(r"T.*[+-]\d{4}$", iso_text) else iso_text
    # Python < 3.11.? only accepts 3 or 6 fractional digits; normalise to 6.
    iso_text = re.sub(r"\.(\d+)", lambda mm: "." + (mm.group(1) + "000000")[:6], iso_text, count=1)
    try:
        dt = datetime.fromisoformat(iso_text)
    except ValueError:
        raise TimeParseError(f"unrecognised timestamp {text[:64]!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _epoch(num: float) -> float:
    if num != num or num < 0:  # NaN or negative
        raise TimeParseError("invalid epoch")
    if num > 1e14:  # microseconds
        return num / 1e6
    if num > 1e11:  # milliseconds
        return num / 1000.0
    return num


def iso(ts: float | None) -> str:
    """Format epoch seconds as ``YYYY-MM-DDTHH:MM:SS[.mmm]Z`` (UTC)."""
    if ts is None:
        return ""
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    if abs(ts - round(ts)) < 0.0005:
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------------- sanitise

_CTRL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def sanitise(value: Any, limit: int = MAX_STR) -> str:
    """Coerce to str, strip control/bidi characters and cap at *limit* characters."""
    text = value if isinstance(value, str) else str(value)
    text = _CTRL_RE.sub("", text)
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "\u2026"
    return text


def sanitise_tree(obj: Any, limit: int = MAX_STR, depth: int = 0) -> Any:
    """Recursively sanitise every string (keys included) in a JSON-like structure."""
    if depth > 12:
        return sanitise(obj, limit)
    if isinstance(obj, str):
        return sanitise(obj, limit)
    if isinstance(obj, dict):
        return {sanitise(k, 100): sanitise_tree(v, limit, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitise_tree(v, limit, depth + 1) for v in obj[:200]]
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, float):
        return obj if obj == obj and abs(obj) != float("inf") else None
    return sanitise(obj, limit)


# ------------------------------------------------------------------------ events

@dataclass(slots=True)
class Event:
    """A normalised HTTP request, from an access log or a Suricata ``http`` record."""

    ts: float
    asset: str
    src: str
    method: str = ""
    path: str = ""
    query: str = ""
    status: int = 0
    ua: str = ""
    bytes: int = 0
    host: str = ""
    user: str = ""
    location: str = ""
    peer: str = ""
    entity: str = ""
    input: str = ""
    # Annotations filled in by the engine before detectors run (or by earlier detectors).
    tool: str = ""
    tool_class: str = ""
    cve: str = ""
    # Optional request telemetry captured when logged (used by detectors only; not in evidence).
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    kind = "http"

    @property
    def uri(self) -> str:
        """Path joined with the query string."""
        return f"{self.path}?{self.query}" if self.query else self.path


@dataclass(slots=True)
class AlertEvent:
    """A Suricata ``alert`` record mapped to an ADF Sentinel category and severity."""

    ts: float
    asset: str
    src: str
    signature: str
    signature_id: int
    category: str = "attack-attempt"
    severity: str = "medium"
    title: str = ""
    method: str = ""
    path: str = ""
    status: int = 0
    ua: str = ""
    host: str = ""
    dest_port: int = 0
    entity: str = ""
    input: str = ""
    tool: str = ""
    tool_class: str = ""

    kind = "alert"

    @property
    def uri(self) -> str:
        return self.path


@dataclass(slots=True)
class LivenessEvent:
    """Any eve record that only proves the sensor is alive (``stats`` and friends)."""

    ts: float
    event_type: str = "stats"
    input: str = ""

    kind = "liveness"


CATEGORIES: tuple[str, ...] = (
    "tool-fingerprint",
    "recon",
    "automation",
    "auth-guessing",
    "auth-spray",
    "auth-success-after-failures",
    "attack-attempt",
    "signature",
    "vuln-confirmed",
    "exploit-success",
    "campaign",
    "sensor-health",
    "brand-impersonation",
)
ATTACK_CATEGORIES = frozenset({"attack-attempt", "vuln-confirmed", "exploit-success"})


def evidence_item(ev: Event | AlertEvent) -> dict[str, Any]:
    """Build one evidence entry from an event (redacted; sanitised later)."""
    item: dict[str, Any] = {
        "ts": iso(ev.ts),
        "method": ev.method,
        "path": redact(ev.uri),
        "status": ev.status,
        "ua": redact(ev.ua),
    }
    if isinstance(ev, AlertEvent):
        item["signature_id"] = ev.signature_id
        item["signature"] = redact(ev.signature)
    return item


# ---------------------------------------------------------------------- findings

@dataclass
class Finding:
    """A detector's statement that something happened, before policy decides."""

    category: str
    severity: str
    title: str
    basis: str  # "measured" | "inferred"
    key: str
    ts: float
    asset: str
    src: str
    entity: str
    first_ts: float | None = None
    count: int = 1
    detections: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    features: dict[str, Any] = field(default_factory=dict)
    recommended: list[str] = field(default_factory=list)


def alert_id(key: str, first_utc: str) -> str:
    """Deterministic alert id: ``sha256(key|first_utc)[:16]``."""
    return hashlib.sha256(f"{key}|{first_utc}".encode("utf-8")).hexdigest()[:16]


def build_alert(finding: Finding, *, alert_type: str, first_ts: float, count: int,
                created_ts: float, asset_info: dict[str, Any], reason: str,
                outbound: bool, suppressed_before: int) -> dict[str, Any]:
    """Assemble an ``adfs.alert/v1`` document from a finding plus policy context."""
    first_utc = iso(first_ts)
    detections = []
    for det in finding.detections[:MAX_DETECTIONS]:
        d = dict(det)
        if "msg" in d:
            d["msg"] = redact(str(d["msg"]))
        detections.append(d)
    alert = {
        "schema": ALERT_SCHEMA,
        "id": alert_id(finding.key, first_utc),
        "type": alert_type,
        "created_utc": iso(created_ts),
        "severity": finding.severity,
        "category": finding.category,
        "title": redact(finding.title),
        "basis": finding.basis,
        "asset": {
            "name": finding.asset,
            "ip": str(asset_info.get("ip", "")),
            "ports": [int(p) for p in asset_info.get("ports", []) if isinstance(p, int)],
        },
        "source": {"ip": finding.src, "entity": finding.entity},
        "first_utc": first_utc,
        "last_utc": iso(finding.ts),
        "count": count,
        "detections": detections,
        "evidence": finding.evidence[:MAX_EVIDENCE],
        "features": finding.features,
        "recommended": finding.recommended[:10],
        "policy": {"phase": 1, "decision": "notify", "reason": reason, "outbound": outbound},
        "suppressed_before": suppressed_before,
    }
    return sanitise_tree(alert)
