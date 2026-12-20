"""Data-driven CVE fast-path rule loader and detector (``cve``).

Rules live in the bundled ``adf_sentinel/data/cve_rules.toml`` plus any ``*.toml``
files in ``[detect] cve_rules_dir`` (loaded alphabetically after the bundled
file; a rule with the same ``id`` replaces the bundled entry). Matching runs
case-insensitively with ``re.search`` against the raw + 1–2 percent-decoded
request target (``pattern``), the logged request body (``body_regex``), and/or
each logged header as ``name: value`` (``header_regex``). At least one of the
three regexes must be configured per rule; a rule matches when any configured
regex matches.

Corroboration (``vuln-confirmed``, ``basis="inferred"``) is a **heuristic**:
access logs do not include response bodies, so confirmation only infers likely
success when a matching or path-related request from the same ``(asset, entity)``
within ``success.window_s`` returns a status in ``success.statuses`` and (when
configured) at least ``success.min_bytes`` response bytes.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, unquote_plus

from adf_sentinel.data import DATA_DIR
from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.kev import KevCache, load_kev_cache, resolve_kev_path
from adf_sentinel.model import Event, Finding, evidence_item, is_severity, iso, sev_rank
from adf_sentinel.state import Cooldown, EntityStore

BUNDLED_CVE_RULES_PATH = os.path.join(DATA_DIR, "cve_rules.toml")
MAX_PROBE = 4096
DEFAULT_SUCCESS_WINDOW_S = 60.0

TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_RULE_KEYS = frozenset({
    "id", "name", "published", "stacks", "severity", "kev", "source", "methods",
    "pattern", "body_regex", "header_regex", "success",
})
_SUCCESS_KEYS = frozenset({"statuses", "min_bytes", "window_s"})


class CveRuleError(Exception):
    """Raised when one or more CVE rule files fail validation."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = list(errors)


def validate_tags(where: str, raw: Any, errors: list[str]) -> list[str]:
    """Validate a list of short lowercase stack/asset tags; return deduplicated list."""
    if not isinstance(raw, list):
        errors.append(f"{where}: expected a list of short lowercase tags")
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not TAG_RE.match(item):
            errors.append(
                f"{where}: invalid tag {item!r} (expected 1..32 lowercase chars [a-z0-9._-])"
            )
            continue
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass(frozen=True)
class SuccessSpec:
    """Optional response-corroboration heuristic for a CVE rule."""

    statuses: tuple[int, ...]
    min_bytes: int | None = None
    window_s: float = DEFAULT_SUCCESS_WINDOW_S
    statuses_set: frozenset[int] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "statuses_set", frozenset(self.statuses))

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"statuses": list(self.statuses), "window_s": self.window_s}
        if self.min_bytes is not None:
            d["min_bytes"] = self.min_bytes
        return d


@dataclass(frozen=True)
class CveRule:
    """One compiled CVE fast-path rule."""

    id: str
    name: str
    pattern: str = ""
    regex: re.Pattern[str] | None = None
    published: str = ""
    stacks: tuple[str, ...] = ()
    severity: str = ""  # empty = unset -> "high" if KEV else "medium"
    kev: bool = False
    source: str = ""
    methods: tuple[str, ...] = ()
    success: SuccessSpec | None = None
    body_regex: str = ""
    body_rx: re.Pattern[str] | None = None
    header_regex: str = ""
    header_rx: re.Pattern[str] | None = None
    stacks_set: frozenset[str] = field(init=False)
    methods_set: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "stacks_set", frozenset(self.stacks))
        object.__setattr__(self, "methods_set", frozenset(m.upper() for m in self.methods))

    def applies_to(self, asset_tags: frozenset[str]) -> bool:
        """True if this rule applies to an asset with *asset_tags*."""
        if not self.stacks_set or not asset_tags:
            return True
        return bool(self.stacks_set & asset_tags)

    def matches_method(self, method: str) -> bool:
        """True if *method* satisfies the rule's method filter (empty = any)."""
        if not self.methods_set:
            return True
        return (method or "").upper() in self.methods_set

    def effective_kev(self, kev_cache: KevCache) -> bool:
        """True if flagged KEV in the rule itself or present in *kev_cache*."""
        return self.kev or (self.id in kev_cache)

    def effective_severity(self, kev_cache: KevCache) -> str:
        """Rule severity if explicitly set, else ``high`` for KEV or ``medium``."""
        if self.severity:
            return self.severity
        return "high" if self.effective_kev(kev_cache) else "medium"


def _parse_success(where: str, raw: Any, errors: list[str]) -> SuccessSpec | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        errors.append(f"{where}.success: expected a table")
        return None
    for k in raw:
        if k not in _SUCCESS_KEYS:
            errors.append(f"{where}.success: unknown key {k!r}")
    raw_statuses = raw.get("statuses")
    statuses: list[int] = []
    if not isinstance(raw_statuses, list) or not raw_statuses:
        errors.append(f"{where}.success.statuses: expected a non-empty list of HTTP status codes")
    else:
        for st in raw_statuses:
            if isinstance(st, bool) or not isinstance(st, int) or not 100 <= st <= 599:
                errors.append(f"{where}.success.statuses: invalid status {st!r} (expected 100..599)")
            else:
                statuses.append(st)
    min_bytes: int | None = None
    if "min_bytes" in raw:
        mb = raw["min_bytes"]
        if isinstance(mb, bool) or not isinstance(mb, int) or mb < 0:
            errors.append(f"{where}.success.min_bytes: expected an integer >= 0")
        else:
            min_bytes = mb
    window_s = DEFAULT_SUCCESS_WINDOW_S
    if "window_s" in raw:
        ws = raw["window_s"]
        if isinstance(ws, bool) or not isinstance(ws, (int, float)) or float(ws) <= 0:
            errors.append(f"{where}.success.window_s: expected a number > 0")
        else:
            window_s = float(ws)
    if not statuses:
        return None
    return SuccessSpec(statuses=tuple(statuses), min_bytes=min_bytes, window_s=window_s)


def _parse_optional_regex(
    where: str, key: str, entry: dict[str, Any], errors: list[str],
) -> tuple[str, re.Pattern[str] | None, bool]:
    if key not in entry or entry[key] is None:
        return "", None, False
    raw = entry[key]
    if not isinstance(raw, str) or not raw:
        errors.append(f"{where}.{key}: expected a non-empty string")
        return "", None, True
    try:
        return raw, re.compile(raw, re.IGNORECASE), True
    except re.error as exc:
        errors.append(f"{where}.{key}: invalid regex ({exc})")
        return raw, None, True


def parse_cve_doc(doc: Any, *, source_label: str = "cve_rules.toml") -> tuple[list[CveRule], list[str]]:
    """Validate one parsed TOML rule document and return ``(rules, errors)``."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return [], [f"{source_label}: root must be a table"]
    for k in doc:
        if k != "cve":
            errors.append(f"{source_label}: unknown top-level key {k!r}")
    raw_list = doc.get("cve")
    if raw_list is None:
        return [], errors
    if isinstance(raw_list, dict):
        errors.append(f"{source_label}: use [[cve]] (array of tables)")
        return [], errors
    if not isinstance(raw_list, list) or not all(isinstance(x, dict) for x in raw_list):
        errors.append(f"{source_label}: cve must be an array of tables")
        return [], errors

    rules: list[CveRule] = []
    seen_ids: set[str] = set()
    for i, entry in enumerate(raw_list):
        where = f"{source_label}:cve[{i}]"
        before = len(errors)
        for k in entry:
            if k not in _RULE_KEYS:
                errors.append(f"{where}: unknown key {k!r}")

        cid = entry.get("id")
        if not isinstance(cid, str) or not cid.strip():
            errors.append(f"{where}: id is required")
            cid_s = ""
        else:
            cid_s = cid.strip()
            if cid_s.upper() in seen_ids:
                errors.append(f"{where}: duplicate id {cid_s!r}")
            else:
                seen_ids.add(cid_s.upper())

        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{where}: name is required")
            name_s = ""
        else:
            name_s = name.strip()

        pattern_s, rx, has_pat = _parse_optional_regex(where, "pattern", entry, errors)
        body_s, body_rx, has_body = _parse_optional_regex(where, "body_regex", entry, errors)
        header_s, header_rx, has_hdr = _parse_optional_regex(where, "header_regex", entry, errors)
        if not (has_pat or has_body or has_hdr):
            errors.append(f"{where}: pattern is required unless body_regex or header_regex is set")

        published = entry.get("published", "")
        if not isinstance(published, str):
            errors.append(f"{where}.published: expected a string")
            published = ""

        source = entry.get("source", "")
        if not isinstance(source, str):
            errors.append(f"{where}.source: expected a string")
            source = ""

        kev_raw = entry.get("kev", False)
        if not isinstance(kev_raw, bool):
            errors.append(f"{where}.kev: expected true/false")
            kev_flag = False
        else:
            kev_flag = kev_raw

        sev_raw = entry.get("severity", "")
        if not isinstance(sev_raw, str):
            errors.append(f"{where}.severity: expected a string")
            sev = ""
        elif sev_raw and not is_severity(sev_raw):
            errors.append(f"{where}.severity: invalid severity {sev_raw!r}")
            sev = ""
        else:
            sev = sev_raw

        stacks = validate_tags(f"{where}.stacks", entry.get("stacks", []), errors)

        methods_raw = entry.get("methods", [])
        methods: list[str] = []
        if not isinstance(methods_raw, list):
            errors.append(f"{where}.methods: expected a list of HTTP method strings")
        else:
            for m in methods_raw:
                if not isinstance(m, str) or not m.strip():
                    errors.append(f"{where}.methods: expected non-empty method string, got {m!r}")
                else:
                    up = m.strip().upper()
                    if up not in methods:
                        methods.append(up)

        success = _parse_success(where, entry.get("success"), errors)

        if len(errors) == before and (rx is not None or body_rx is not None or header_rx is not None):
            rules.append(CveRule(
                id=cid_s,
                name=name_s,
                pattern=pattern_s,
                regex=rx,
                published=published.strip(),
                stacks=tuple(stacks),
                severity=sev,
                kev=kev_flag,
                source=source.strip(),
                methods=tuple(methods),
                success=success,
                body_regex=body_s,
                body_rx=body_rx,
                header_regex=header_s,
                header_rx=header_rx,
            ))

    return rules, errors


def _load_toml_rules(path: str) -> tuple[list[CveRule], list[str]]:
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except FileNotFoundError:
        return [], [f"CVE rules file not found: {path}"]
    except tomllib.TOMLDecodeError as exc:
        return [], [f"{path}: TOML syntax error ({exc})"]
    except OSError as exc:
        return [], [f"{path}: cannot read ({exc})"]
    return parse_cve_doc(doc, source_label=path)


_BUNDLED_CACHE: list[CveRule] | None = None


def load_bundled_cve_rules() -> list[CveRule]:
    """Load and cache the bundled ``adf_sentinel/data/cve_rules.toml`` rules."""
    global _BUNDLED_CACHE
    if _BUNDLED_CACHE is None:
        rules, errors = _load_toml_rules(BUNDLED_CVE_RULES_PATH)
        if errors:
            raise CveRuleError(errors)
        _BUNDLED_CACHE = rules
    return list(_BUNDLED_CACHE)


def load_cve_rules(rules_dir: str = "", *, include_bundled: bool = True,
                   bundled_path: str | None = None) -> list[CveRule]:
    """Load bundled CVE rules plus any ``*.toml`` overrides/additions from *rules_dir*."""
    errors: list[str] = []
    merged: dict[str, CveRule] = {}

    if include_bundled:
        if bundled_path is None:
            try:
                base_rules = load_bundled_cve_rules()
            except CveRuleError as exc:
                errors.extend(exc.errors)
                base_rules = []
        else:
            base_rules, b_errs = _load_toml_rules(bundled_path)
            errors.extend(b_errs)
        for rule in base_rules:
            merged[rule.id.upper()] = rule

    if rules_dir:
        if not os.path.exists(rules_dir):
            errors.append(f"detect.cve_rules_dir: directory not found: {rules_dir}")
        elif not os.path.isdir(rules_dir):
            errors.append(f"detect.cve_rules_dir: not a directory: {rules_dir}")
        else:
            try:
                names = sorted(os.listdir(rules_dir))
            except OSError as exc:
                errors.append(f"detect.cve_rules_dir: cannot list {rules_dir}: {exc}")
                names = []
            for entry in names:
                if not entry.endswith(".toml") or entry.startswith("."):
                    continue
                full = os.path.join(rules_dir, entry)
                if not os.path.isfile(full):
                    continue
                extra, e_errs = _load_toml_rules(full)
                errors.extend(e_errs)
                for rule in extra:
                    merged[rule.id.upper()] = rule

    if errors:
        raise CveRuleError(errors)
    return list(merged.values())


def _decode_variants(path: str, query: str) -> list[str]:
    """Return deduplicated request-target strings: raw, 1-pass decoded, and 2-pass decoded."""
    p0 = (path or "")[:MAX_PROBE]
    q0 = (query or "")[:MAX_PROBE]
    if not q0 and "?" in p0:
        p0, _, q0 = p0.partition("?")

    p1 = unquote(p0)
    q1 = unquote_plus(q0) if q0 else ""
    p2 = unquote(p1) if p1 != p0 else p1
    q2 = unquote(q1) if q1 and ("%" in q1) else q1

    def _join(p: str, q: str) -> str:
        return f"{p}?{q}" if q else p

    out: list[str] = []
    for candidate in (_join(p0, q0), _join(p1, q1), _join(p2, q2)):
        if candidate and candidate not in out:
            out.append(candidate[:MAX_PROBE])
    return out


def _is_related_path(attempt_path: str, ev_path: str) -> bool:
    """True when *ev_path* hits the same non-root endpoint or parent/child path as *attempt_path*."""
    a = (attempt_path or "").partition("?")[0].rstrip("/").lower()
    b = (ev_path or "").partition("?")[0].rstrip("/").lower()
    if not a or not b:
        return False
    if a == b:
        return True
    return a.startswith(b + "/") or b.startswith(a + "/")


class CveRuleTable:
    """Compiled table of CVE fast-path rules."""

    def __init__(self, rules: list[CveRule]):
        self.rules: list[CveRule] = list(rules)
        self.by_id: dict[str, CveRule] = {r.id: r for r in self.rules}

    def match_with_source(
        self, path: str, query: str = "", *, method: str = "",
        asset_tags: frozenset[str] = frozenset(),
        body: str = "", headers: dict[str, str] | None = None,
    ) -> list[tuple[CveRule, str]]:
        """Return ``[(rule, matched), ...]`` with ``matched`` in ``uri`` / ``body`` / ``header``."""
        p = path if isinstance(path, str) else ""
        q = query if isinstance(query, str) else ""
        b = body[:MAX_PROBE] if isinstance(body, str) else ""
        hdrs = headers if isinstance(headers, dict) else {}
        if not p and not q and not b and not hdrs:
            return []
        candidates = [r for r in self.rules if r.applies_to(asset_tags) and r.matches_method(method)]
        if not candidates:
            return []
        variants = _decode_variants(p, q) if (p or q) else []
        header_lines = (
            [f"{str(k).lower()}: {v}" for k, v in hdrs.items()]
            if hdrs and any(r.header_rx is not None for r in candidates)
            else []
        )
        matched: list[tuple[CveRule, str]] = []
        for r in candidates:
            if r.regex is not None and variants and any(r.regex.search(v) for v in variants):
                matched.append((r, "uri"))
            elif r.body_rx is not None and b and r.body_rx.search(b):
                matched.append((r, "body"))
            elif r.header_rx is not None and header_lines and any(r.header_rx.search(h) for h in header_lines):
                matched.append((r, "header"))
        return matched

    def match(
        self, path: str, query: str = "", *, method: str = "",
        asset_tags: frozenset[str] = frozenset(),
        body: str = "", headers: dict[str, str] | None = None,
    ) -> list[CveRule]:
        """Return every rule matching the request target/body/headers, method, and asset tags."""
        return [
            r for r, _src in self.match_with_source(
                path, query, method=method, asset_tags=asset_tags, body=body, headers=headers,
            )
        ]


class _AttemptState:
    __slots__ = ("by_cve",)

    def __init__(self) -> None:
        # cve_id -> (attempt_ts, attempt_path, attempt_evidence_item)
        self.by_cve: dict[str, tuple[float, str, dict[str, Any]]] = {}


@register
class CveDetector(Detector):
    """``cve``: hot-CVE access-log rules -> ``attack-attempt`` + heuristic ``vuln-confirmed``.

    Corroboration (``vuln-confirmed``, ``basis="inferred"``) is a heuristic only:
    access logs carry no response bodies, so confirmation relies on a matching or
    path-related request for the same ``(asset, entity)`` within ``success.window_s``
    returning a configured status and minimum byte count.
    """

    name = "cve"
    REEMIT_S = 30.0

    def __init__(self, cfg, ua, *, rules: list[CveRule] | None = None,
                 kev: KevCache | None = None):
        super().__init__(cfg, ua)
        if rules is not None:
            loaded_rules = list(rules)
        elif getattr(cfg, "cve_rules", None) is not None:
            loaded_rules = list(cfg.cve_rules)
        else:
            loaded_rules = load_cve_rules(cfg.detect.get("cve_rules_dir", ""))
        self.table = CveRuleTable(loaded_rules)
        if kev is not None:
            self.kev = kev
        else:
            kev_path = resolve_kev_path(cfg.detect.get("cve_kev_path", ""), cfg.state_dir)
            self.kev = load_kev_cache(kev_path)
        self._asset_tags: dict[str, frozenset[str]] = {
            a.name: frozenset(a.tags) for a in cfg.assets
        }
        self.cool = Cooldown(self.REEMIT_S)
        max_window = max(
            (r.success.window_s for r in loaded_rules if r.success is not None),
            default=DEFAULT_SUCCESS_WINDOW_S,
        )
        self.attempts: EntityStore[_AttemptState] = EntityStore(
            _AttemptState, ttl_s=max(max_window, DEFAULT_SUCCESS_WINDOW_S)
        )

    def _recommended_attempt(self, rule: CveRule) -> list[str]:
        if rule.source:
            return [f"Confirm the host is patched / check vendor advisory {rule.source}"]
        return [f"Confirm the host is patched / check vendor advisory for {rule.id}"]

    def _rule_features(self, rule: CveRule, is_kev: bool, **extra: Any) -> dict[str, Any]:
        feat: dict[str, Any] = {
            "cve": rule.id, "name": rule.name, "kev": is_kev, "stacks": list(rule.stacks),
        }
        for key, val in (("pattern", rule.pattern), ("body_regex", rule.body_regex),
                         ("header_regex", rule.header_regex)):
            if val:
                feat[key] = val
        feat.update(extra)
        return feat

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []

        tags = self._asset_tags.get(ev.asset, frozenset())
        hits = self.table.match_with_source(
            ev.path, ev.query, method=ev.method, asset_tags=tags,
            body=ev.body, headers=ev.headers,
        )
        if hits and not ev.cve:
            ev.cve = hits[0][0].id

        findings: list[Finding] = []
        ev_item: dict[str, Any] | None = None
        entity_key = (ev.asset, ev.entity)

        # Snapshot any prior active attempts before updating, so corroboration preserves
        # the initial probe timestamp/evidence when a subsequent request succeeds.
        existing_st = self.attempts.peek(entity_key)
        prior_attempts: dict[str, tuple[float, str, dict[str, Any]]] = (
            dict(existing_st.by_cve) if existing_st is not None else {}
        )

        if hits:
            ev_item = evidence_item(ev)
            for rule, matched_part in hits:
                is_kev = rule.effective_kev(self.kev)
                severity = rule.effective_severity(self.kev)
                if rule.success is not None:
                    st = self.attempts.get(entity_key, ev.ts)
                    st.by_cve[rule.id] = (ev.ts, ev.path, ev_item)

                key = f"cve|{ev.asset}|{ev.entity}|{rule.id}"
                if not self.cool.allow(key, ev.ts, sev_rank(severity)):
                    continue
                findings.append(Finding(
                    category="attack-attempt",
                    severity=severity,
                    title=f"CVE exploitation attempt: {rule.name} ({rule.id})",
                    basis="measured",
                    key=key,
                    ts=ev.ts,
                    first_ts=ev.ts,
                    count=1,
                    asset=ev.asset,
                    src=ev.src,
                    entity=ev.entity,
                    detections=[{
                        "rule": f"adfs:cve:{rule.id}",
                        "msg": f"{rule.name} \u2014 {rule.id}",
                        "count": 1,
                    }],
                    evidence=[ev_item],
                    features=self._rule_features(rule, is_kev, matched=matched_part),
                    recommended=self._recommended_attempt(rule),
                ))

        # Corroboration check -> inferred vuln-confirmed.
        st = self.attempts.peek(entity_key)
        if st is not None and st.by_cve:
            matched_ids = {r.id for r, _src in hits}
            expired: list[str] = []
            for cid, (cur_ts, cur_path, cur_ev) in list(st.by_cve.items()):
                rule = self.table.by_id.get(cid)
                if rule is None or rule.success is None:
                    expired.append(cid)
                    continue
                spec = rule.success

                # Prefer a prior active attempt in the window when available so evidence
                # shows both the initial attempt and the confirming response.
                prior = prior_attempts.get(cid)
                if prior is not None and 0.0 <= (ev.ts - prior[0]) <= spec.window_s:
                    att_ts, att_path, att_ev = prior
                    same_event = False
                else:
                    att_ts, att_path, att_ev = cur_ts, cur_path, cur_ev
                    same_event = cid in matched_ids

                dt = ev.ts - att_ts
                if dt > spec.window_s:
                    expired.append(cid)
                    continue
                if dt < 0.0:
                    continue
                if ev.status not in spec.statuses_set:
                    continue
                if spec.min_bytes is not None and ev.bytes < spec.min_bytes:
                    continue
                if cid not in matched_ids and not _is_related_path(att_path, ev.path):
                    continue

                confirm_key = f"cve-confirmed|{ev.asset}|{ev.entity}|{rule.id}"
                if not self.cool.allow(confirm_key, ev.ts, sev_rank("high")):
                    continue
                if ev_item is None:
                    ev_item = evidence_item(ev)
                evidence = [ev_item] if same_event else [att_ev, ev_item]
                is_kev = rule.effective_kev(self.kev)
                findings.append(Finding(
                    category="vuln-confirmed",
                    severity="high",
                    title=f"Possible CVE exploitation succeeded: {rule.name} ({rule.id})",
                    basis="inferred",
                    key=confirm_key,
                    ts=ev.ts,
                    first_ts=att_ts,
                    count=1,
                    asset=ev.asset,
                    src=ev.src,
                    entity=ev.entity,
                    detections=[{
                        "rule": f"adfs:cve-confirmed:{rule.id}",
                        "msg": f"{rule.name} \u2014 {rule.id} (status {ev.status}, {ev.bytes} bytes)",
                        "count": 1,
                    }],
                    evidence=evidence,
                    features=self._rule_features(
                        rule, is_kev, status=ev.status, bytes=ev.bytes,
                        attempt_utc=iso(att_ts), window_s=spec.window_s,
                    ),
                    recommended=self._recommended_attempt(rule) + list(RECOMMENDED["vuln-confirmed"]),
                ))
            for cid in expired:
                st.by_cve.pop(cid, None)

        return findings

    def prune(self, now: float) -> None:
        self.cool.prune(now)
        self.attempts.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {
            "cool": self.cool.snapshot(),
            "attempts": self.attempts.snapshot(
                lambda s: {
                    cid: [ts, path, ev_doc]
                    for cid, (ts, path, ev_doc) in s.by_cve.items()
                }
            ),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        if not isinstance(snap, dict):
            return
        self.cool.restore(snap.get("cool", {}))

        def _load(raw: Any) -> _AttemptState:
            st = _AttemptState()
            if isinstance(raw, dict):
                for cid, row in raw.items():
                    if isinstance(row, (list, tuple)) and len(row) >= 3:
                        try:
                            ts = float(row[0])
                            path = str(row[1])
                            ev_doc = row[2] if isinstance(row[2], dict) else {}
                            st.by_cve[str(cid)] = (ts, path, ev_doc)
                        except (TypeError, ValueError):
                            continue
            return st

        self.attempts.restore(snap.get("attempts", []), _load)
