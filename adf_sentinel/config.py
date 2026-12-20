"""Configuration: TOML loading, ``${ENV}`` expansion, defaults and validation.

All defaults live here (``*_DEFAULTS`` tables). Relative paths in the config are resolved
against the directory that contains the config file, so a config and its state travel
together. Unknown keys — at the top level and inside every section — are errors, so a typo
never silently disables a detector.
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
import tomllib
from dataclasses import dataclass, field
from typing import Any

from adf_sentinel.allowlist import AllowlistEntry, validate_allowlist_entry
from adf_sentinel.brandwatch.candidates import is_valid_domain, is_valid_label, normalize_domain
from adf_sentinel.detectors.cve import CveRuleError, load_cve_rules, validate_tags
from adf_sentinel.kev import load_kev_cache, resolve_kev_path
from adf_sentinel.model import SEVERITIES, is_severity


class ConfigError(Exception):
    """Raised for an invalid configuration; ``errors`` lists every problem found."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = list(errors)


ENGINE_DEFAULTS: dict[str, Any] = {
    "state_dir": "./state",
    "eve_path": "",
    "start_at": "end",
    "poll_interval_s": 0.5,
    "status_every_s": 15.0,
    "heartbeat_s": 0.0,
    "allowed_lateness_s": 5.0,
    "resume": False,
    "allowlist_enabled": True,
}
POLICY_DEFAULTS: dict[str, Any] = {
    "min_severity": "low",
    "dedupe_window_s": 300.0,
    "reminder_s": 900.0,
    "max_alerts_per_hour": 60,
    "max_critical_per_hour": 30,
    "kill_switch_file": "./KILL",
    "allowed_actions": ["notify"],
}
DETECT_DEFAULTS: dict[str, Any] = {
    "recon_window_s": 60.0,
    "recon_min_requests": 60,
    "recon_min_paths": 40,
    "distributed_window_s": 300.0,
    "distributed_min_sources": 3,
    "distributed_min_paths": 5,
    "automation_window_s": 60.0,
    "automation_min_requests": 25,
    "automation_static_extensions": [
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp",
    ],
    "auth_window_s": 300.0,
    "auth_min_failures": 10,
    "auth_min_usernames": 5,
    "auth_success_after_failures": 5,
    "auth_paths": "(?i)(/login|/signin|/auth|/token|/session)",
    "auth_fail_statuses": [401, 403],
    "auth_success_statuses": [200],
    "campaign_window_s": 900.0,
    "campaign_gap_s": 8.0,
    "campaign_gap_min_s": 4.0,
    "campaign_min_episodes": 3,
    "campaign_min_attack_episodes": 2,
    "campaign_min_tools": 2,
    "campaign_single_tool_min_episodes": 5,
    "campaign_adaptive_gap": True,
    "campaign_min_stages": 2,
    "campaign_min_confidence": 0.65,
    "campaign_stage_enum_paths": 10,
    "campaign_enum_4xx_ratio": 0.5,
    "campaign_metronome_cv": 0.15,
    "campaign_metronome_penalty": 0.25,
    "cve_rules_dir": "",
    "cve_kev_path": "",
}
SENSOR_DEFAULTS: dict[str, Any] = {
    "trusted_proxies": [],
    "heartbeat_s": None,  # alias of engine.heartbeat_s; wins when set
}
ASSET_DEFAULTS: dict[str, Any] = {"name": None, "ip": "", "ports": [], "tags": []}
ACCESS_LOG_DEFAULTS: dict[str, Any] = {
    "name": None, "path": None, "format": "nginx-json", "asset": "", "fields": {}, "hosts": {},
}
NOTIFY_DEFAULTS: dict[str, Any] = {
    "name": None, "type": None, "enabled": True, "min_severity": "medium", "categories": [],
    "timeout_s": 5.0, "retries": 3, "backoff_s": 1.0, "path": "", "url": "", "secret": "",
}
BRANDWATCH_DEFAULTS: dict[str, Any] = {
    "domains": [],
    "keywords": ["login", "secure", "verify", "support", "account", "update", "signin"],
    "tlds": ["com", "net", "org", "co", "io", "my", "xyz", "top", "info", "online", "site", "click"],
    "max_candidates": 500,
    "state_file": "",
    "timeout_s": 5.0,
    "http_max_bytes": 200_000,
}
ALLOWLIST_DEFAULTS: dict[str, Any] = {
    "name": None,
    "reason": None,
    "cidr": [],
    "ua_regex": "",
    "asset": "",
    "categories": [],
    "expires_utc": "",
}

TOP_LEVEL = {"engine", "policy", "detect", "sensor", "asset", "access_log", "notify", "brandwatch", "allowlist"}
ACCESS_FORMATS = ("nginx-json", "envoy-json", "json")
NOTIFY_TYPES = ("file", "stdout", "webhook", "slack")
FIELD_NAMES = ("ts", "src", "xff", "method", "uri", "path", "query", "status", "ua", "host",
               "bytes", "user", "location", "body", "headers", "request")
LOCAL_CHANNEL_TYPES = ("file", "stdout")

_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


@dataclass
class AssetCfg:
    name: str
    ip: str = ""
    ports: list[int] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class AccessLogCfg:
    name: str
    path: str
    format: str = "nginx-json"
    asset: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    hosts: dict[str, str] = field(default_factory=dict)


@dataclass
class NotifyCfg:
    name: str
    type: str
    enabled: bool = True
    min_severity: str = "medium"
    categories: list[str] = field(default_factory=list)
    timeout_s: float = 5.0
    retries: int = 3
    backoff_s: float = 1.0
    path: str = ""
    url: str = ""
    secret: str = ""
    unresolved: list[str] = field(default_factory=list)

    @property
    def local(self) -> bool:
        """Local channels keep delivering when the kill switch is on."""
        return self.type in LOCAL_CHANNEL_TYPES


@dataclass
class Config:
    engine: dict[str, Any]
    policy: dict[str, Any]
    detect: dict[str, Any]
    sensor: dict[str, Any]
    assets: list[AssetCfg]
    access_logs: list[AccessLogCfg]
    notify: list[NotifyCfg]
    base_dir: str = "."
    source_path: str = ""
    placeholders_resolved: list[str] = field(default_factory=list)
    placeholders_unresolved: list[str] = field(default_factory=list)
    cve_rules: list[Any] | None = None
    brandwatch: dict[str, Any] = field(default_factory=lambda: {
        k: (list(v) if isinstance(v, list) else v) for k, v in BRANDWATCH_DEFAULTS.items()
    })
    allowlist: list[AllowlistEntry] = field(default_factory=list)

    def asset(self, name: str) -> AssetCfg | None:
        for a in self.assets:
            if a.name == name:
                return a
        return None

    def asset_info(self, name: str) -> dict[str, Any]:
        a = self.asset(name)
        return {"ip": a.ip, "ports": list(a.ports)} if a else {"ip": "", "ports": []}

    @property
    def heartbeat_s(self) -> float:
        return float(self.engine["heartbeat_s"])

    @property
    def state_dir(self) -> str:
        return self.engine["state_dir"]


# ------------------------------------------------------------------ expansion

def _expand(obj: Any, path: str, resolved: list[str], unresolved: list[str]) -> Any:
    if isinstance(obj, str):
        def sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            val = os.environ.get(name)
            if val is None or (val == "" and default is not None):
                if default is not None:
                    resolved.append(f"{path}:{name}")
                    return default
                unresolved.append(f"{path}:{name}")
                return m.group(0)
            resolved.append(f"{path}:{name}")
            return val
        return _PLACEHOLDER_RE.sub(sub, obj)
    if isinstance(obj, dict):
        return {k: _expand(v, f"{path}.{k}" if path else k, resolved, unresolved) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand(v, f"{path}[{i}]", resolved, unresolved) for i, v in enumerate(obj)]
    return obj


# ------------------------------------------------------------------ validation

def _coerce(where: str, key: str, value: Any, default: Any, errors: list[str]) -> Any:
    """Check *value* against the type implied by *default*; return the coerced value."""
    label = f"{where}.{key}"
    if default is None and key in ("heartbeat_s",):
        default = 0.0
    if isinstance(default, bool):
        if not isinstance(value, bool):
            errors.append(f"{label}: expected true/false")
            return default
        return value
    if isinstance(default, int) and not isinstance(default, bool):
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{label}: expected an integer")
            return default
        if value < 0:
            errors.append(f"{label}: must be >= 0")
        return value
    if isinstance(default, float):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{label}: expected a number")
            return default
        if value < 0:
            errors.append(f"{label}: must be >= 0")
        return float(value)
    if isinstance(default, str) or default is None:
        if not isinstance(value, str):
            errors.append(f"{label}: expected a string")
            return default
        return value
    if isinstance(default, list):
        if not isinstance(value, list):
            errors.append(f"{label}: expected a list")
            return list(default)
        return list(value)
    if isinstance(default, dict):
        if not isinstance(value, dict):
            errors.append(f"{label}: expected a table")
            return dict(default)
        return dict(value)
    return value


def _section(raw: Any, where: str, defaults: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    out = {k: (list(v) if isinstance(v, list) else dict(v) if isinstance(v, dict) else v)
           for k, v in defaults.items()}
    if raw is None:
        return out
    if not isinstance(raw, dict):
        errors.append(f"{where}: expected a table")
        return out
    for key, value in raw.items():
        if key not in defaults:
            errors.append(f"{where}: unknown key {key!r}")
            continue
        out[key] = _coerce(where, key, value, defaults[key], errors)
    return out


def _array(raw: Any, where: str, errors: list[str]) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, dict):
        errors.append(f"{where}: use [[{where}]] (array of tables)")
        return []
    if not isinstance(raw, list) or not all(isinstance(x, dict) for x in raw):
        errors.append(f"{where}: expected an array of tables")
        return []
    return raw


def _resolve_path(base_dir: str, value: str) -> str:
    if not value:
        return value
    value = os.path.expanduser(value)
    return value if os.path.isabs(value) else os.path.normpath(os.path.join(base_dir, value))


def _int_list(where: str, values: list[Any], errors: list[str], lo: int, hi: int) -> list[int]:
    out = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            errors.append(f"{where}: {v!r} is not an integer in {lo}..{hi}")
        else:
            out.append(v)
    return out


def resolve_brandwatch_state_path(state_file: str, state_dir: str) -> str:
    """Return the effective brandwatch state path (configured override or ``state_dir/brandwatch.json``)."""
    return state_file if state_file else os.path.join(state_dir, "brandwatch.json")


def _validate_brandwatch(raw: Any, base_dir: str, errors: list[str]) -> dict[str, Any]:
    bw = _section(raw, "brandwatch", BRANDWATCH_DEFAULTS, errors)

    norm_domains: list[str] = []
    seen_domains: set[str] = set()
    for item in bw["domains"]:
        if not isinstance(item, str):
            errors.append(f"brandwatch.domains: expected string hostname, got {item!r}")
            continue
        dom = normalize_domain(item)
        if not is_valid_domain(dom):
            errors.append(f"brandwatch.domains: invalid hostname {item!r} (need lowercase DNS name with 2+ labels)")
            continue
        if dom not in seen_domains:
            seen_domains.add(dom)
            norm_domains.append(dom)
    bw["domains"] = norm_domains

    norm_keywords: list[str] = []
    seen_kw: set[str] = set()
    for item in bw["keywords"]:
        if not isinstance(item, str):
            errors.append(f"brandwatch.keywords: expected string, got {item!r}")
            continue
        kw = item.strip().lower()
        if not kw or not is_valid_label(kw):
            errors.append(f"brandwatch.keywords: invalid keyword token {item!r}")
            continue
        if kw not in seen_kw:
            seen_kw.add(kw)
            norm_keywords.append(kw)
    bw["keywords"] = norm_keywords

    norm_tlds: list[str] = []
    seen_tld: set[str] = set()
    for item in bw["tlds"]:
        if not isinstance(item, str):
            errors.append(f"brandwatch.tlds: expected string, got {item!r}")
            continue
        tld = item.strip().lower().strip(".")
        parts = tld.split(".") if tld else []
        if not parts or not all(is_valid_label(p) for p in parts) or parts[-1].isdigit():
            errors.append(f"brandwatch.tlds: invalid TLD {item!r}")
            continue
        if tld not in seen_tld:
            seen_tld.add(tld)
            norm_tlds.append(tld)
    bw["tlds"] = norm_tlds

    if not 1 <= bw["max_candidates"] <= 5000:
        errors.append("brandwatch.max_candidates: must be in 1..5000")
    if bw["timeout_s"] <= 0:
        errors.append("brandwatch.timeout_s: must be > 0")
    if bw["http_max_bytes"] < 1:
        errors.append("brandwatch.http_max_bytes: must be >= 1")
    bw["state_file"] = _resolve_path(base_dir, bw["state_file"])
    return bw


def config_from_dict(raw: dict[str, Any], base_dir: str = ".", source_path: str = "") -> Config:
    """Validate a parsed TOML document and return a :class:`Config` (or raise ConfigError)."""
    errors: list[str] = []
    if not isinstance(raw, dict):
        raise ConfigError(["config root must be a table"])
    for key in raw:
        if key not in TOP_LEVEL:
            errors.append(f"unknown top-level key {key!r}")
    resolved: list[str] = []
    unresolved: list[str] = []
    raw = _expand(raw, "", resolved, unresolved)

    engine = _section(raw.get("engine"), "engine", ENGINE_DEFAULTS, errors)
    policy = _section(raw.get("policy"), "policy", POLICY_DEFAULTS, errors)
    detect = _section(raw.get("detect"), "detect", DETECT_DEFAULTS, errors)
    sensor = _section(raw.get("sensor"), "sensor", SENSOR_DEFAULTS, errors)
    brandwatch = _validate_brandwatch(raw.get("brandwatch"), base_dir, errors)

    if sensor.get("heartbeat_s") is not None:
        engine["heartbeat_s"] = float(sensor["heartbeat_s"])
    sensor["heartbeat_s"] = engine["heartbeat_s"]
    if engine["start_at"] not in ("end", "begin"):
        errors.append("engine.start_at: must be 'end' or 'begin'")
    if engine["poll_interval_s"] <= 0:
        errors.append("engine.poll_interval_s: must be > 0")
    if engine["status_every_s"] <= 0:
        errors.append("engine.status_every_s: must be > 0")
    for k in ("state_dir", "eve_path"):
        engine[k] = _resolve_path(base_dir, engine[k])
    policy["kill_switch_file"] = _resolve_path(base_dir, policy["kill_switch_file"])

    if not is_severity(policy["min_severity"]):
        errors.append(f"policy.min_severity: must be one of {', '.join(SEVERITIES)}")
    actions = policy["allowed_actions"]
    bad = [a for a in actions if a != "notify"]
    if bad:
        errors.append(f"policy.allowed_actions: phase 1 is notify-only; rejected {bad!r}")
    policy["allowed_actions"] = [a for a in actions if a == "notify"]
    for k in ("dedupe_window_s", "reminder_s"):
        if policy[k] <= 0:
            errors.append(f"policy.{k}: must be > 0")

    try:
        re.compile(detect["auth_paths"])
    except re.error as exc:
        errors.append(f"detect.auth_paths: invalid regex ({exc})")
    for k in ("auth_fail_statuses", "auth_success_statuses"):
        detect[k] = _int_list(f"detect.{k}", detect[k], errors, 100, 599)
    for k in ("recon_window_s", "distributed_window_s", "automation_window_s",
              "auth_window_s", "campaign_window_s", "campaign_gap_s"):
        if detect[k] <= 0:
            errors.append(f"detect.{k}: must be > 0")
    if detect["distributed_min_sources"] < 2:
        errors.append("detect.distributed_min_sources: must be >= 2")
    for k in ("recon_min_requests", "recon_min_paths", "distributed_min_paths",
              "automation_min_requests", "auth_min_failures", "auth_min_usernames",
              "auth_success_after_failures", "campaign_min_episodes", "campaign_min_tools",
              "campaign_single_tool_min_episodes", "campaign_min_stages", "campaign_stage_enum_paths"):
        if detect[k] < 1:
            errors.append(f"detect.{k}: must be >= 1")
    raw_exts = detect["automation_static_extensions"]
    if not raw_exts:
        errors.append("detect.automation_static_extensions: must be a non-empty list")
    else:
        norm_exts: list[str] = []
        seen_exts: set[str] = set()
        for item in raw_exts:
            if (
                not isinstance(item, str)
                or len(item) < 2
                or not item.startswith(".")
                or any(ch.isspace() for ch in item)
            ):
                errors.append(
                    f"detect.automation_static_extensions: invalid extension {item!r} "
                    "(expected string starting with '.')"
                )
                continue
            ext = item.lower()
            if ext not in seen_exts:
                seen_exts.add(ext)
                norm_exts.append(ext)
        if norm_exts:
            detect["automation_static_extensions"] = norm_exts
    for k in ("campaign_min_confidence", "campaign_enum_4xx_ratio"):
        if not 0.0 <= detect[k] <= 1.0:
            errors.append(f"detect.{k}: must be in 0.0..1.0")
    for k in ("campaign_metronome_cv", "campaign_metronome_penalty"):
        if not 0.0 < detect[k] <= 1.0:
            errors.append(f"detect.{k}: must be in (0.0, 1.0]")
    for k in ("cve_rules_dir", "cve_kev_path"):
        detect[k] = _resolve_path(base_dir, detect[k])
    cve_rules: list[Any] = []
    try:
        cve_rules = load_cve_rules(detect["cve_rules_dir"])
    except CveRuleError as exc:
        errors.extend(exc.errors)

    proxies = []
    for cidr in sensor["trusted_proxies"]:
        try:
            proxies.append(str(ipaddress.ip_network(str(cidr), strict=False)))
        except ValueError:
            errors.append(f"sensor.trusted_proxies: invalid CIDR {cidr!r}")
    sensor["trusted_proxies"] = proxies

    assets: list[AssetCfg] = []
    for i, a in enumerate(_array(raw.get("asset"), "asset", errors)):
        s = _section(a, f"asset[{i}]", ASSET_DEFAULTS, errors)
        if not s["name"]:
            errors.append(f"asset[{i}]: name is required")
            continue
        if s["ip"]:
            try:
                ipaddress.ip_address(s["ip"])
            except ValueError:
                errors.append(f"asset[{i}].ip: invalid IP {s['ip']!r}")
        ports = _int_list(f"asset[{i}].ports", s["ports"], errors, 1, 65535)
        tags = validate_tags(f"asset[{i}].tags", s["tags"], errors)
        if any(x.name == s["name"] for x in assets):
            errors.append(f"asset[{i}]: duplicate name {s['name']!r}")
        assets.append(AssetCfg(name=s["name"], ip=s["ip"], ports=ports, tags=tags))
    asset_names = {a.name for a in assets}

    logs: list[AccessLogCfg] = []
    for i, a in enumerate(_array(raw.get("access_log"), "access_log", errors)):
        where = f"access_log[{i}]"
        s = _section(a, where, ACCESS_LOG_DEFAULTS, errors)
        if not s["name"]:
            errors.append(f"{where}: name is required")
        if not s["path"]:
            errors.append(f"{where}: path is required")
        if s["format"] not in ACCESS_FORMATS:
            errors.append(f"{where}.format: must be one of {', '.join(ACCESS_FORMATS)}")
        for fk, fv in s["fields"].items():
            if fk not in FIELD_NAMES:
                errors.append(f"{where}.fields: unknown field {fk!r} (allowed: {', '.join(FIELD_NAMES)})")
            elif not isinstance(fv, str) or not fv:
                errors.append(f"{where}.fields.{fk}: expected a non-empty string")
        if s["format"] == "json":
            f = s["fields"]
            if "ts" not in f or "src" not in f or not ({"uri", "path", "request"} & set(f)):
                errors.append(f"{where}.fields: format 'json' needs at least ts, src and uri/path")
        if s["asset"] and s["asset"] not in asset_names:
            errors.append(f"{where}.asset: unknown asset {s['asset']!r}")
        for hk, hv in s["hosts"].items():
            if not isinstance(hv, str) or hv not in asset_names:
                errors.append(f"{where}.hosts[{hk!r}]: unknown asset {hv!r}")
        if any(x.name == s["name"] for x in logs):
            errors.append(f"{where}: duplicate name {s['name']!r}")
        logs.append(AccessLogCfg(name=s["name"] or f"access-{i}", path=_resolve_path(base_dir, s["path"] or ""),
                                 format=s["format"], asset=s["asset"],
                                 fields=dict(s["fields"]), hosts={k.lower(): v for k, v in s["hosts"].items()}))

    channels: list[NotifyCfg] = []
    for i, n in enumerate(_array(raw.get("notify"), "notify", errors)):
        where = f"notify[{i}]"
        s = _section(n, where, NOTIFY_DEFAULTS, errors)
        name = s["name"] or f"notify-{i}"
        if not s["name"]:
            errors.append(f"{where}: name is required")
        if s["type"] not in NOTIFY_TYPES:
            errors.append(f"{where}.type: must be one of {', '.join(NOTIFY_TYPES)}")
        if not is_severity(s["min_severity"]):
            errors.append(f"{where}.min_severity: must be one of {', '.join(SEVERITIES)}")
        if s["retries"] > 10:
            errors.append(f"{where}.retries: must be <= 10")
        if s["timeout_s"] <= 0:
            errors.append(f"{where}.timeout_s: must be > 0")
        mine = [u for u in unresolved if u.startswith(f"notify[{i}].")]
        if s["enabled"]:
            for u in mine:
                errors.append(f"{where}: unresolved placeholder {u.split(':', 1)[1]!r} in enabled channel")
            if s["type"] == "file" and not s["path"]:
                errors.append(f"{where}: file channel needs path")
            if s["type"] in ("webhook", "slack"):
                if not s["url"].lower().startswith("https://"):
                    errors.append(f"{where}.url: must be an https:// URL")
        if any(c.name == name for c in channels):
            errors.append(f"{where}: duplicate name {name!r}")
        channels.append(NotifyCfg(
            name=name, type=s["type"] or "", enabled=s["enabled"], min_severity=s["min_severity"],
            categories=[str(c) for c in s["categories"]], timeout_s=s["timeout_s"], retries=s["retries"],
            backoff_s=s["backoff_s"], path=_resolve_path(base_dir, s["path"]), url=s["url"],
            secret=s["secret"], unresolved=[u.split(":", 1)[1] for u in mine]))

    allowlist: list[AllowlistEntry] = []
    seen_allowlist: set[str] = set()
    for i, a in enumerate(_array(raw.get("allowlist"), "allowlist", errors)):
        where = f"allowlist[{i}]"
        s = _section(a, where, ALLOWLIST_DEFAULTS, errors)
        entry = validate_allowlist_entry(s, where, seen_allowlist, errors)
        if entry is not None:
            allowlist.append(entry)

    if errors:
        raise ConfigError(errors)
    return Config(engine=engine, policy=policy, detect=detect, sensor=sensor, assets=assets,
                  access_logs=logs, notify=channels, base_dir=base_dir, source_path=source_path,
                  placeholders_resolved=resolved, placeholders_unresolved=unresolved,
                  cve_rules=cve_rules, brandwatch=brandwatch, allowlist=allowlist)


def load_config(path: str) -> Config:
    """Read and validate a TOML config file."""
    try:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    except FileNotFoundError:
        raise ConfigError([f"config file not found: {path}"]) from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError([f"TOML syntax error: {exc}"]) from None
    except OSError as exc:
        raise ConfigError([f"cannot read config: {exc}"]) from None
    base_dir = os.path.dirname(os.path.abspath(path))
    return config_from_dict(raw, base_dir=base_dir, source_path=os.path.abspath(path))


def default_config(base_dir: str = ".", **overrides: Any) -> Config:
    """A minimal valid config (one asset ``app``), with optional section overrides."""
    raw: dict[str, Any] = {"asset": [{"name": "app", "ip": "127.0.0.1", "ports": [8080]}]}
    for section, values in overrides.items():
        raw[section] = values
    return config_from_dict(raw, base_dir=base_dir)


def summary(cfg: Config, *, now: float | None = None) -> dict[str, Any]:
    """JSON-ready summary of a resolved config (secrets masked) for ``check-config``."""
    def chan(c: NotifyCfg) -> dict[str, Any]:
        d: dict[str, Any] = {"name": c.name, "type": c.type, "enabled": c.enabled, "local": c.local,
                             "min_severity": c.min_severity, "categories": c.categories,
                             "retries": c.retries, "timeout_s": c.timeout_s}
        if c.path:
            d["path"] = c.path
        if c.url:
            d["url"] = re.sub(r"^(https?://[^/]+).*$", r"\1/…", c.url)
        d["secret"] = "set" if c.secret else "unset"
        if c.unresolved:
            d["unresolved"] = c.unresolved
        return d
    kev = load_kev_cache(resolve_kev_path(cfg.detect.get("cve_kev_path", ""), cfg.state_dir))
    cve_count = (
        len(cfg.cve_rules)
        if cfg.cve_rules is not None
        else len(load_cve_rules(cfg.detect.get("cve_rules_dir", "")))
    )
    now_ts = time.time() if now is None else float(now)
    return {
        "ok": True,
        "config": cfg.source_path,
        "engine": cfg.engine,
        "policy": cfg.policy,
        "detect": cfg.detect,
        "sensor": cfg.sensor,
        "assets": [{"name": a.name, "ip": a.ip, "ports": a.ports, "tags": a.tags} for a in cfg.assets],
        "access_logs": [{"name": a.name, "path": a.path, "format": a.format, "asset": a.asset,
                         "hosts": a.hosts, "fields": a.fields} for a in cfg.access_logs],
        "channels": [chan(c) for c in cfg.notify],
        "allowlist": [e.to_summary_dict(now_ts) for e in cfg.allowlist],
        "placeholders": {
            "resolved": sorted({p.split(":", 1)[1] for p in cfg.placeholders_resolved}),
            "unresolved": sorted({p.split(":", 1)[1] for p in cfg.placeholders_unresolved}),
        },
        "cve_rules": cve_count,
        "kev_loaded": kev.loaded,
        "brandwatch": cfg.brandwatch,
        "brandwatch_domains": len(cfg.brandwatch["domains"]),
        "brandwatch_candidates_cap": cfg.brandwatch["max_candidates"],
    }
