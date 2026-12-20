"""Parsers: JSON access-log lines and Suricata eve.json records -> normalised events.

Every parser raises :class:`ParseError` for a line it cannot use; the engine counts it and
moves on. Nothing in here may raise anything else on attacker-controlled input.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs

from adf_sentinel.config import AccessLogCfg, Config
from adf_sentinel.data import load as load_data
from adf_sentinel.entity import AssetResolver, TrustedProxies, entity_key, normalise_ip
from adf_sentinel.model import (AlertEvent, Event, LivenessEvent, SEVERITIES, TimeParseError,
                             parse_ts)


class ParseError(ValueError):
    """A log line that cannot be turned into an event."""


# Candidate source keys per normalised field. User ``fields`` override these.
PRESETS: dict[str, dict[str, list[str]]] = {
    "nginx-json": {
        "ts": ["time_iso8601", "time_local", "msec", "@timestamp", "timestamp", "time"],
        "src": ["remote_addr", "realip_remote_addr", "client_ip", "client"],
        "xff": ["http_x_forwarded_for", "x_forwarded_for"],
        "method": ["request_method", "method"],
        "uri": ["request_uri"],
        "path": ["uri", "path"],
        "query": ["args", "query_string"],
        "status": ["status"],
        "ua": ["http_user_agent", "user_agent"],
        "host": ["http_host", "host", "server_name"],
        "bytes": ["body_bytes_sent", "bytes_sent"],
        "user": ["remote_user", "user"],
        "location": ["sent_http_location", "upstream_http_location"],
        "body": ["request_body"],
        "headers": ["headers"],
        "request": ["request"],
    },
    "envoy-json": {
        "ts": ["start_time", "timestamp", "@timestamp"],
        "src": ["downstream_remote_address", "downstream_direct_remote_address", "client_ip"],
        "xff": ["x_forwarded_for", "x-forwarded-for"],
        "method": ["method"],
        "uri": ["path", "x_envoy_original_path"],
        "status": ["response_code"],
        "ua": ["user_agent"],
        "host": ["authority", "host"],
        "bytes": ["bytes_sent"],
        "user": ["user"],
        "location": ["location", "resp_location"],
        "body": ["request_body"],
        "headers": ["headers"],
    },
    "json": {},
}

USER_KEYS = ("username", "user", "login", "email", "user_name", "uname", "userid", "account")
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_REQUEST_LINE_RE = re.compile(r"^([A-Z]{1,16})\s+(\S+)(?:\s+HTTP/[\d.]+)?$")
_CATEGORY_RE = re.compile(r"[^a-z0-9\-]")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
CATEGORY_SEVERITY = {"attack-attempt": "medium", "vuln-confirmed": "high", "exploit-success": "critical"}
MAX_FIELD = 4096
MAX_BODY = 4096
MAX_HEADERS = 64
MAX_HEADER_NAME = 128
MAX_HEADER_VALUE = 1024


def _loads(line: str) -> dict[str, Any]:
    text = line.strip()
    if not text:
        raise ParseError("empty line")
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        # nginx without escape=json writes \xHH sequences; repair and retry once.
        try:
            obj = json.loads(_HEX_ESCAPE_RE.sub(r"\\u00\1", text))
        except (ValueError, RecursionError):
            raise ParseError("invalid JSON") from None
    if not isinstance(obj, dict):
        raise ParseError("not a JSON object")
    return obj


def get_path(obj: Any, dotted: str) -> Any:
    """Resolve a dotted key (``a.b.0.c``); numeric parts index lists. Exact keys win."""
    if isinstance(obj, dict) and dotted in obj:
        return obj[dotted]
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _str(value: Any) -> str:
    if value is None or isinstance(value, (dict, list)):
        return ""
    text = str(value)
    if text == "-":
        return ""
    return text[:MAX_FIELD]


def _int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError, OverflowError):
        return 0


def _body(value: Any) -> str:
    """Normalise a logged request body string: store as-is, clipped to ``MAX_BODY``."""
    if not isinstance(value, str) or value == "-":
        return ""
    return value[:MAX_BODY]


def _header_scalar(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip()[:MAX_HEADER_VALUE]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)[:MAX_HEADER_VALUE]
    return None


def _parse_headers(raw: Any) -> dict[str, str]:
    """Normalise a JSON header object or ``Name: value`` text block to ``{lower: first}``."""
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if len(out) >= MAX_HEADERS:
                break
            if not isinstance(k, str):
                continue
            name = k.strip().lower()
            if not name or len(name) > MAX_HEADER_NAME or name in out:
                continue
            if isinstance(v, list):
                if not v:
                    continue
                val = _header_scalar(v[0])
            else:
                val = _header_scalar(v)
            if val is None:
                continue
            out[name] = val
        return out
    if isinstance(raw, str):
        for line in raw.splitlines():
            if len(out) >= MAX_HEADERS:
                break
            stripped = line.strip()
            if not stripped or ":" not in stripped:
                continue
            raw_name, _, raw_val = stripped.partition(":")
            name = raw_name.strip().lower()
            if not name or not _HEADER_NAME_RE.match(name) or name in out:
                continue
            out[name] = raw_val.strip()[:MAX_HEADER_VALUE]
        return out
    return out


def username_from_body(body: Any) -> str:
    """Best-effort username from a form-encoded or JSON request body."""
    if not body:
        return ""
    if isinstance(body, dict):
        for k in USER_KEYS:
            if isinstance(body.get(k), str) and body[k]:
                return body[k][:200]
        return ""
    if not isinstance(body, str):
        return ""
    body = body.strip()[:MAX_FIELD]
    try:
        if body.startswith("{"):
            obj = json.loads(body)
            if isinstance(obj, dict):
                for k in USER_KEYS:
                    if isinstance(obj.get(k), str) and obj[k]:
                        return obj[k][:200]
            return ""
        qs = parse_qs(body, keep_blank_values=False, max_num_fields=50)
    except (ValueError, RecursionError):
        return ""
    for k in USER_KEYS:
        if qs.get(k):
            return qs[k][0][:200]
    return ""


class AccessLogParser:
    """Parse one configured access log's JSON lines into :class:`Event`."""

    def __init__(self, cfg: AccessLogCfg, proxies: TrustedProxies):
        self.name = cfg.name
        self.proxies = proxies
        self.assets = AssetResolver(cfg.hosts, cfg.asset)
        preset = {k: list(v) for k, v in PRESETS.get(cfg.format, {}).items()}
        for key, src in cfg.fields.items():
            preset[key] = [src]
        self.fields = preset

    def _field(self, obj: dict[str, Any], name: str) -> Any:
        for key in self.fields.get(name, ()):
            val = get_path(obj, key)
            if val is not None and val != "" and val != "-":
                return val
        return None

    def parse(self, line: str) -> Event:
        obj = _loads(line)
        raw_ts = self._field(obj, "ts")
        if raw_ts is None:
            raise ParseError("missing timestamp")
        try:
            ts = parse_ts(raw_ts)
        except TimeParseError as exc:
            raise ParseError(str(exc)) from None
        peer = _str(self._field(obj, "src"))
        if not peer:
            raise ParseError("missing client address")
        method = _str(self._field(obj, "method")).upper()
        uri = _str(self._field(obj, "uri"))
        if not uri:
            request = _str(self._field(obj, "request"))
            m = _REQUEST_LINE_RE.match(request.strip()) if request else None
            if m:
                method = method or m.group(1)
                uri = m.group(2)
        if not uri:
            uri = _str(self._field(obj, "path"))
        if not uri:
            raise ParseError("missing request URI")
        path, _, query = uri.partition("?")
        if not query:
            query = _str(self._field(obj, "query"))
        host = _str(self._field(obj, "host"))
        src = self.proxies.client_ip(peer, _str(self._field(obj, "xff")))
        raw_body = self._field(obj, "body")
        user = _str(self._field(obj, "user"))
        if not user:
            user = username_from_body(raw_body)
        body = _body(raw_body)
        headers = _parse_headers(self._field(obj, "headers"))
        return Event(
            ts=ts, asset=self.assets.resolve(host), src=src, method=method[:16], path=path,
            query=query, status=_int(self._field(obj, "status")), ua=_str(self._field(obj, "ua")),
            bytes=max(0, _int(self._field(obj, "bytes"))), host=host, user=user,
            location=_str(self._field(obj, "location")), peer=normalise_ip(peer),
            entity=entity_key(src), input=self.name, body=body, headers=headers)


def load_signature_map() -> dict[int, dict[str, str]]:
    """``signature_id -> {category, severity, title}`` from ``data/suricata_map.toml``."""
    out: dict[int, dict[str, str]] = {}
    for row in load_data("suricata_map.toml").get("signature", []):
        try:
            out[int(row["sid"])] = {k: str(row[k]) for k in ("category", "severity", "title") if k in row}
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _meta_first(meta: Any, key: str) -> str:
    """First metadata value for ``key``. Accepts both shapes Suricata emits: an object
    ({"adfs_category": ["attack-attempt"]}) and a list of "key value" strings
    (["adfs_category attack-attempt"])."""
    if isinstance(meta, dict):
        val = meta.get(key)
        if isinstance(val, list):
            val = val[0] if val else ""
        return _str(val).strip().lower()
    if isinstance(meta, list):
        prefix = key.lower() + " "
        for item in meta:
            s = _str(item)
            if s.lower().startswith(prefix):
                return s[len(prefix):].strip().lower()
    return ""


class EveParser:
    """Parse Suricata eve.json records (``http``, ``alert``; everything else = liveness)."""

    def __init__(self, cfg: Config, proxies: TrustedProxies, name: str = "eve",
                 sig_map: dict[int, dict[str, str]] | None = None):
        self.name = name
        self.proxies = proxies
        self.sig_map = load_signature_map() if sig_map is None else sig_map
        self.asset_ips: dict[str, list[tuple[str, list[int]]]] = {}
        for a in cfg.assets:
            if a.ip:
                self.asset_ips.setdefault(normalise_ip(a.ip), []).append((a.name, a.ports))
        hosts: dict[str, str] = {}
        for log in cfg.access_logs:
            hosts.update(log.hosts)
        default = cfg.assets[0].name if len(cfg.assets) == 1 else ""
        if not default and cfg.access_logs and len({a.asset for a in cfg.access_logs}) == 1:
            default = cfg.access_logs[0].asset
        self.hosts = AssetResolver(hosts, default)

    def _asset(self, dest_ip: str, dest_port: int, hostname: str) -> str:
        cands = self.asset_ips.get(dest_ip)
        if cands:
            for name, ports in cands:
                if not ports or dest_port in ports:
                    return name
            return cands[0][0]
        return self.hosts.resolve(hostname)

    def _client(self, obj: dict[str, Any], src_ip: str) -> str:
        xff = _str(obj.get("xff")) or _str(get_path(obj, "http.xff"))
        return self.proxies.client_ip(src_ip, xff)

    def parse(self, line: str) -> Event | AlertEvent | LivenessEvent:
        obj = _loads(line)
        etype = _str(obj.get("event_type"))
        if not etype:
            raise ParseError("eve record without event_type")
        try:
            ts = parse_ts(obj.get("timestamp"))
        except TimeParseError as exc:
            raise ParseError(str(exc)) from None
        if etype not in ("http", "alert"):
            return LivenessEvent(ts=ts, event_type=etype[:32], input=self.name)
        src_ip = normalise_ip(_str(obj.get("src_ip")))
        dest_ip = normalise_ip(_str(obj.get("dest_ip")))
        src_port, dest_port = _int(obj.get("src_port")), _int(obj.get("dest_port"))
        http = obj.get("http") if isinstance(obj.get("http"), dict) else {}
        hostname = _str(http.get("hostname"))
        url = _str(http.get("url"))
        path, _, query = url.partition("?")
        if etype == "http":
            if not src_ip:
                raise ParseError("http record without src_ip")
            src = self._client(obj, src_ip)
            port = _int(http.get("http_port")) or dest_port
            return Event(
                ts=ts, asset=self._asset(dest_ip, port, hostname), src=src,
                method=_str(http.get("http_method")).upper()[:16], path=path, query=query,
                status=_int(http.get("status")), ua=_str(http.get("http_user_agent")),
                bytes=max(0, _int(http.get("length"))), host=hostname,
                location=_str(http.get("redirect")), peer=src_ip, entity=entity_key(src),
                input=self.name)

        alert = obj.get("alert")
        if not isinstance(alert, dict):
            raise ParseError("alert record without alert object")
        # Response-direction signatures report the server as src: flip so src is the client.
        source = alert.get("source") if isinstance(alert.get("source"), dict) else None
        if source and _str(source.get("ip")):
            atk_ip = normalise_ip(_str(source.get("ip")))
            if atk_ip == dest_ip:
                src_ip, dest_ip, src_port, dest_port = dest_ip, src_ip, dest_port, src_port
        elif src_ip in self.asset_ips and dest_ip not in self.asset_ips:
            src_ip, dest_ip, src_port, dest_port = dest_ip, src_ip, dest_port, src_port
        if not src_ip:
            raise ParseError("alert record without src_ip")
        sid = _int(alert.get("signature_id"))
        signature = _str(alert.get("signature")) or f"sid:{sid}"
        meta = alert.get("metadata")
        mapped = self.sig_map.get(sid, {})
        category = (_meta_first(meta, "adfs_category") or _meta_first(meta, "adf_category")
                    or mapped.get("category", "") or "attack-attempt")
        category = _CATEGORY_RE.sub("", category)[:40] or "attack-attempt"
        severity = _meta_first(meta, "adfs_severity") or _meta_first(meta, "adf_severity")
        if severity not in SEVERITIES:
            severity = mapped.get("severity", "") if mapped.get("category", category) == category else ""
        if severity not in SEVERITIES:
            severity = CATEGORY_SEVERITY.get(category, "medium")
        src = self._client(obj, src_ip)
        return AlertEvent(
            ts=ts, asset=self._asset(dest_ip, dest_port, hostname), src=src, signature=signature,
            signature_id=sid, category=category, severity=severity,
            title=mapped.get("title", ""), method=_str(http.get("http_method")).upper()[:16],
            path=url, status=_int(http.get("status")), ua=_str(http.get("http_user_agent")),
            host=hostname, dest_port=dest_port, entity=entity_key(src), input=self.name)


def looks_like_eve(line: str) -> bool:
    """Cheap test used by ``replay`` auto-detection."""
    return '"event_type"' in line
