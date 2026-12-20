"""Time-boxed allowlist / suppression for authorised scanners, pentest teams, and partners.

Entries are compiled at config load and evaluated in :meth:`Engine._handle_finding` before
:class:`~adf_sentinel.policy.Policy` runs, so allowlisted findings are audited in
``decisions.jsonl`` as ``allowlisted: <name>`` without consuming rate-cap budget or dedupe
groups.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Sequence

from adf_sentinel.model import CATEGORIES, Finding

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_CATEGORY_SET = frozenset(CATEGORIES)
_ALLOWED_KEYS = frozenset({"name", "reason", "cidr", "ua_regex", "asset", "categories", "expires_utc"})
_ISO_EXPIRY_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:?\d{2})?)?$"
)
_TZ_COMPACT_RE = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_expires_utc(value: str) -> float:
    """Parse an ISO-8601 expiry timestamp (accepting trailing ``Z``) into UTC epoch seconds.

    Naive timestamps are interpreted as UTC. Raises :class:`ValueError` on invalid input.
    """
    if not isinstance(value, str):
        raise ValueError("expected an ISO-8601 timestamp string")
    text = value.strip()
    if not text or not _ISO_EXPIRY_RE.match(text):
        raise ValueError(f"invalid ISO-8601 timestamp {value!r}")
    iso_text = text.replace(" ", "T", 1) if "T" not in text and " " in text else text
    if iso_text.endswith(("Z", "z")):
        iso_text = iso_text[:-1] + "+00:00"
    if "T" in iso_text and re.search(r"[+-]\d{4}$", iso_text):
        iso_text = _TZ_COMPACT_RE.sub(r"\1:\2", iso_text)
    iso_text = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], iso_text, count=1)
    try:
        dt = datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp {value!r}: {exc}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ts = dt.timestamp()
    if not math.isfinite(ts):
        raise ValueError(f"invalid ISO-8601 timestamp {value!r}")
    return ts


def _parse_finding_ip(finding: Finding) -> IPAddress | None:
    """Extract and parse a finding's source IP (falling back to ``entity`` when ``src`` is blank)."""
    raw_src = finding.src.strip() if isinstance(finding.src, str) else ""
    candidate = raw_src if raw_src else (finding.entity.strip() if isinstance(finding.entity, str) else "")
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _ip_in_networks(ip: IPAddress, networks: tuple[IPNetwork, ...]) -> bool:
    if any(ip.version == net.version and ip in net for net in networks):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        return any(mapped.version == net.version and mapped in net for net in networks)
    return False


def _evidence_matches_ua(evidence: Any, pattern: re.Pattern[str]) -> bool:
    if not isinstance(evidence, (list, tuple)):
        return False
    for item in evidence:
        if not isinstance(item, dict):
            continue
        ua = item.get("ua")
        if isinstance(ua, str) and ua and pattern.search(ua) is not None:
            return True
    return False


@dataclass(frozen=True)
class AllowlistEntry:
    """One validated, compiled ``[[allowlist]]`` entry."""

    name: str
    reason: str
    cidr: tuple[str, ...] = ()
    ua_regex: str = ""
    asset: str = ""
    categories: tuple[str, ...] = ()
    expires_utc: str = ""
    expires_ts: float | None = None
    networks: tuple[IPNetwork, ...] = field(init=False, repr=False, compare=False)
    ua_pattern: re.Pattern[str] | None = field(init=False, repr=False, compare=False)
    category_set: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        nets: list[IPNetwork] = []
        norm_cidrs: list[str] = []
        for raw_c in self.cidr:
            net = ipaddress.ip_network(raw_c, strict=False)
            nets.append(net)
            norm_cidrs.append(str(net))
        object.__setattr__(self, "cidr", tuple(norm_cidrs))
        object.__setattr__(self, "networks", tuple(nets))

        pattern = re.compile(self.ua_regex) if self.ua_regex else None
        object.__setattr__(self, "ua_pattern", pattern)

        cats = tuple(self.categories)
        object.__setattr__(self, "categories", cats)
        object.__setattr__(self, "category_set", frozenset(cats))

        if self.expires_utc and self.expires_ts is None:
            object.__setattr__(self, "expires_ts", parse_expires_utc(self.expires_utc))

    def is_expired(self, now: float) -> bool:
        """True once ``now`` is strictly past ``expires_utc``."""
        return self.expires_ts is not None and now > self.expires_ts

    def matches(self, finding: Finding, now: float) -> bool:
        """Return True if this entry is active at *now* and every configured selector matches."""
        if self.is_expired(now):
            return False
        if not self.networks and self.ua_pattern is None:
            return False
        if self.asset and finding.asset != self.asset:
            return False
        if self.category_set and finding.category not in self.category_set:
            return False
        if self.networks:
            ip = _parse_finding_ip(finding)
            if ip is None or not _ip_in_networks(ip, self.networks):
                return False
        if self.ua_pattern is not None:
            if not _evidence_matches_ua(finding.evidence, self.ua_pattern):
                return False
        return True

    def to_summary_dict(self, now: float) -> dict[str, Any]:
        """JSON-ready representation for ``check-config`` and ``allowlist list``."""
        return {
            "name": self.name,
            "reason": self.reason,
            "expires_utc": self.expires_utc,
            "cidr": list(self.cidr),
            "ua_regex": self.ua_regex,
            "asset": self.asset,
            "categories": list(self.categories),
            "expired": self.is_expired(now),
        }


def validate_allowlist_entry(
    section: dict[str, Any],
    where: str,
    seen_names: set[str],
    errors: list[str],
) -> AllowlistEntry | None:
    """Validate one coerced ``[[allowlist]]`` section dict; append any errors and return entry or None."""
    err_before = len(errors)

    raw_name = section.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) else ""
    if not name:
        errors.append(f"{where}: name is required")
    elif name in seen_names:
        errors.append(f"{where}: duplicate name {name!r}")
    else:
        seen_names.add(name)

    raw_reason = section.get("reason")
    reason = raw_reason.strip() if isinstance(raw_reason, str) else ""
    if not reason:
        errors.append(f"{where}: reason is required")

    raw_cidrs = section.get("cidr")
    norm_cidrs: list[str] = []
    seen_cidrs: set[str] = set()
    if isinstance(raw_cidrs, list):
        for item in raw_cidrs:
            if not isinstance(item, str) or not item.strip():
                errors.append(f"{where}.cidr: invalid CIDR {item!r}")
                continue
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
            except ValueError:
                errors.append(f"{where}.cidr: invalid CIDR {item!r}")
                continue
            norm = str(net)
            if norm not in seen_cidrs:
                seen_cidrs.add(norm)
                norm_cidrs.append(norm)

    ua_regex = section.get("ua_regex") if isinstance(section.get("ua_regex"), str) else ""
    if ua_regex:
        try:
            re.compile(ua_regex)
        except re.error as exc:
            errors.append(f"{where}.ua_regex: invalid regex ({exc})")

    if not raw_cidrs and not ua_regex:
        errors.append(f"{where}: at least one of 'cidr' or 'ua_regex' is required")

    asset = section.get("asset").strip() if isinstance(section.get("asset"), str) else ""

    raw_cats = section.get("categories")
    norm_cats: list[str] = []
    seen_cats: set[str] = set()
    if isinstance(raw_cats, list):
        for item in raw_cats:
            if not isinstance(item, str) or item not in _CATEGORY_SET:
                errors.append(
                    f"{where}.categories: unknown category {item!r} "
                    f"(allowed: {', '.join(CATEGORIES)})"
                )
                continue
            if item not in seen_cats:
                seen_cats.add(item)
                norm_cats.append(item)

    expires_utc = section.get("expires_utc").strip() if isinstance(section.get("expires_utc"), str) else ""
    expires_ts: float | None = None
    if expires_utc:
        try:
            expires_ts = parse_expires_utc(expires_utc)
        except ValueError as exc:
            errors.append(f"{where}.expires_utc: {exc}")

    if len(errors) > err_before:
        return None
    return AllowlistEntry(
        name=name,
        reason=reason,
        cidr=tuple(norm_cidrs),
        ua_regex=ua_regex,
        asset=asset,
        categories=tuple(norm_cats),
        expires_utc=expires_utc,
        expires_ts=expires_ts,
    )


def _compile_raw_entry(raw: dict[str, Any], index: int, seen_names: set[str]) -> AllowlistEntry:
    where = f"allowlist[{index}]"
    errors: list[str] = []
    for k in raw:
        if k not in _ALLOWED_KEYS:
            errors.append(f"{where}: unknown key {k!r}")
    section: dict[str, Any] = {
        "name": raw.get("name"),
        "reason": raw.get("reason"),
        "cidr": raw.get("cidr", []),
        "ua_regex": raw.get("ua_regex", ""),
        "asset": raw.get("asset", ""),
        "categories": raw.get("categories", []),
        "expires_utc": raw.get("expires_utc", ""),
    }
    if not isinstance(section["cidr"], list):
        errors.append(f"{where}.cidr: expected a list")
        section["cidr"] = []
    if not isinstance(section["ua_regex"], str):
        errors.append(f"{where}.ua_regex: expected a string")
        section["ua_regex"] = ""
    if not isinstance(section["asset"], str):
        errors.append(f"{where}.asset: expected a string")
        section["asset"] = ""
    if not isinstance(section["categories"], list):
        errors.append(f"{where}.categories: expected a list")
        section["categories"] = []
    if not isinstance(section["expires_utc"], str):
        errors.append(f"{where}.expires_utc: expected a string")
        section["expires_utc"] = ""
    entry = validate_allowlist_entry(section, where, seen_names, errors)
    if errors or entry is None:
        raise ValueError("; ".join(errors))
    return entry


class Allowlist:
    """Compiled list of time-boxed suppression entries evaluated in config order."""

    def __init__(
        self,
        entries: Sequence[AllowlistEntry | dict[str, Any]] = (),
        *,
        enabled: bool = True,
    ) -> None:
        compiled: list[AllowlistEntry] = []
        seen_names: set[str] = set()
        for i, item in enumerate(entries):
            if isinstance(item, AllowlistEntry):
                if item.name in seen_names:
                    raise ValueError(f"allowlist[{i}]: duplicate name {item.name!r}")
                seen_names.add(item.name)
                compiled.append(item)
            elif isinstance(item, dict):
                compiled.append(_compile_raw_entry(item, i, seen_names))
            else:
                raise TypeError(f"allowlist[{i}]: expected AllowlistEntry or dict")
        self.entries: tuple[AllowlistEntry, ...] = tuple(compiled)
        self.enabled: bool = bool(enabled)

    @classmethod
    def from_config(cls, cfg: Any) -> Allowlist:
        """Compile an :class:`Allowlist` from a validated :class:`~adf_sentinel.config.Config`."""
        return cls(
            entries=getattr(cfg, "allowlist", ()),
            enabled=bool(cfg.engine.get("allowlist_enabled", True)),
        )

    def __len__(self) -> int:
        return len(self.entries)

    def __bool__(self) -> bool:
        return self.enabled and bool(self.entries)

    def match(self, finding: Finding, now: float | None = None) -> str | None:
        """Return the first active matching entry name for *finding* at *now*, or ``None``."""
        if not self.enabled or not self.entries:
            return None
        ts = finding.ts if now is None else float(now)
        if not math.isfinite(ts):
            return None
        for entry in self.entries:
            if entry.matches(finding, ts):
                return entry.name
        return None
