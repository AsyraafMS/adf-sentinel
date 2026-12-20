"""Campaign detection: "an LLM agent is working this target" (basis = inferred).

An agentic attacker alternates between *acting* (a burst of requests from a tool) and
*thinking* (an LLM call that reads the output and plans the next step). Per (asset, entity)
we keep every event of the last ``campaign_window_s`` seconds and look at that rhythm,
the distinct attack stages traversed, and tool diversity.

Episodes
    Runs of activity separated by a gap longer than the *episode gap*. The gap defaults to
    ``campaign_gap_s``. With ``campaign_adaptive_gap`` and >= 20 requests in the window it is
    clamped to ``min(campaign_gap_s, max(campaign_gap_min_s, 20 x median request gap))``:
    a fast scanner's own tempo (median gap of milliseconds) shrinks the gap towards
    ``campaign_gap_min_s`` so its think-pauses still separate episodes, while a slow client
    never stretches it beyond the default.
Attack episodes
    Episodes containing an attack signal: a Suricata signature in the attack categories
    (``attack-attempt`` / ``vuln-confirmed`` / ``exploit-success``), an HTTP request whose
    User-Agent is an *offensive* tool, an HTTP request matching a URI attack pattern
    (:func:`adf_sentinel.detectors.patterns.match_patterns`), a CVE fast-path rule hit
    (``ev.cve`` annotated by :mod:`adf_sentinel.detectors.cve`), or a failed authentication
    request (path matches ``auth_paths`` with status in ``auth_fail_statuses`` or a 3xx
    redirect back to ``auth_paths``).
Tools
    Distinct offensive or scripted User-Agent fingerprints (``curl``, ``python-requests``,
    ``nuclei``…), excluding ``empty-ua`` and non-tool classes (browsers, monitors, crawlers).
Stages
    Computed per episode and unioned across the window:

    * ``enum`` — episode HTTP requests touch >= ``campaign_stage_enum_paths`` distinct paths
      **and** at least ``campaign_enum_4xx_ratio`` (default ``0.5``) of the episode's HTTP
      responses with a numeric status are 4xx (status 400-499);
    * ``auth`` — episode contains an auth-path interaction (a failed auth response, or a
      ``POST`` to an auth path); plain ``GET``/``HEAD`` page fetches returning 200/404 do not
      trigger this stage;
    * ``probe:<class>`` — episode contains a URI/body pattern hit of that class
      (``probe:traversal``, ``probe:sensitive-file``, ``probe:null-byte``, ``probe:sqli``,
      ``probe:cmd-injection``, ``probe:xss``, ``probe:ssti-jndi``);
    * ``probe:cve`` — episode contains an HTTP request matching a CVE fast-path rule
      (``ev.cve``);
    * ``probe:signature`` — episode contains a Suricata ``attack-attempt`` or ``vuln-confirmed``
      alert;
    * ``impact`` — episode contains an ``exploit-success`` signature.
Adaptation
    Response-conditioned follow-up across episodes. Each episode's *revealed paths* are HTTP
    events with a non-empty path and a response status not in ``(0, 403, 404)``. An
    *adaptation hit* is an HTTP event in a strictly later episode whose path (a) equals an
    earlier revealed path, (b) starts with a non-root earlier revealed path as a segment prefix
    (e.g. ``/api`` -> ``/api/challenges/42``), or (c) revisits a revealed path with a different
    method or newly added query string. Distinct ``(later_event_ts, revealed_path)`` pairs are
    counted as ``adaptation_hits`` and scaled via ``min(1, adaptation_hits / 3)``.

Firing (both variants require stage progression, machine-like think pauses, and minimum
confidence):

* **multi-tool / high**: episodes >= ``campaign_min_episodes``, attack episodes >=
  ``campaign_min_attack_episodes``, tools >= ``campaign_min_tools``,
  ``len(stages) >= campaign_min_stages``, ``think_time_pauses >= 0.5``, and
  ``confidence >= campaign_min_confidence``.
* **single-tool / medium**: tools < ``campaign_min_tools``, episodes >=
  ``campaign_single_tool_min_episodes``, attack episodes >= 3,
  ``len(stages) >= campaign_min_stages``, ``think_time_pauses >= 0.5``, and
  ``confidence >= campaign_min_confidence``.
* **critical**: either variant holds and an ``exploit-success`` signature for the entity is
  in the window.

Confidence (0..1, two decimals) is a weighted sum of capped parts, each in [0, 1]:

=====================  ======  ==========================================================
part                   weight  value
=====================  ======  ==========================================================
episodes               0.15    min(1, episodes / 6)
attack_episodes        0.25    min(1, attack_episodes / 3)
tool_diversity         0.15    min(1, tools / 3)
think_time_pauses      0.15    1.0 if 3 s <= median pause <= 60 s; linear to 0 at 120 s;
                               pause / 3 below 3 s; 0 with no pauses; multiplied by
                               campaign_metronome_penalty when >= 3 inter-episode gaps
                               have pause_cv < campaign_metronome_cv
exploit_success        0.10    1.0 if an exploit-success signature is in the window
stages                 0.10    min(1, len(stages) / 2)
adaptation             0.10    min(1, adaptation_hits / 3)
=====================  ======  ==========================================================

A plain busy day — bursts from one non-offensive client with no attack signals — never
fires: attack episodes and stage progression are mandatory in every variant.
"""

from __future__ import annotations

import re
from collections import deque
from statistics import mean, median, pstdev
from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.detectors.fingerprint import TOOL_CLASSES
from adf_sentinel.detectors.patterns import match_patterns
from adf_sentinel.model import ATTACK_CATEGORIES, AlertEvent, Event, Finding, evidence_item, sev_rank
from adf_sentinel.redact import redact
from adf_sentinel.state import Cooldown, EntityStore

WEIGHTS = {
    "episodes": 0.15,
    "attack_episodes": 0.25,
    "tool_diversity": 0.15,
    "think_time_pauses": 0.15,
    "exploit_success": 0.10,
    "stages": 0.10,
    "adaptation": 0.10,
}
EXCLUDED_TOOLS = frozenset({"empty-ua"})
NON_REVEALED_STATUSES = frozenset({0, 403, 404})
SINGLE_TOOL_MIN_ATTACK_EPISODES = 3
MIN_THINK = 0.5
METRONOME_MIN_GAPS = 3
MIN_EVAL_GAP_S = 1.0   # throttle: at most one analyse() per second of event time per (asset, entity) ...
THROTTLE_MIN_EVENTS = 300  # ... but only once the per-entity window holds more than this many events
EVAL_EVERY = 200
MAX_EVENTS = 20_000
MAX_PATH_LEN = 256
MAX_REVEALED_TRACK = 4096

# Attack levels stored per event.
NONE, ATTACK, EXPLOIT = 0, 1, 2

# Legacy v0.2 bitmask constants (accepted by restore/split_episodes for backward compatibility).
_LEGACY_STAGE_AUTH = 1
_LEGACY_STAGE_PROBE = 2
_LEGACY_STAGE_IMPACT = 4

# Stored window event:
# (ts, is_http, level, tool, path, stages, status, bytes, method, has_query).
WindowEvent = tuple[float, bool, int, str, str, tuple[str, ...], int, int, str, bool]


def _safe_int(raw: Any) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def _is_revealed_status(status: int) -> bool:
    """True when an HTTP response status reveals an interesting resource."""
    return status > 0 and status not in NON_REVEALED_STATUSES


def _path_prefixes(path: str) -> list[str]:
    """Return non-root segment prefixes of *path* (e.g. '/api/a/b' -> ['/api', '/api/a'])."""
    out: list[str] = []
    idx = path.find("/", 1)
    while idx != -1:
        out.append(path[:idx])
        idx = path.find("/", idx + 1)
    return out


def _decode_stages(raw: Any, level: int) -> tuple[str, ...]:
    """Normalise stored per-event stage data (new list/tuple or legacy int bitmask)."""
    if isinstance(raw, (list, tuple)):
        return tuple(str(s) for s in raw if s)
    if isinstance(raw, int) and not isinstance(raw, bool):
        out: list[str] = []
        if raw & _LEGACY_STAGE_AUTH:
            out.append("auth")
        if raw & _LEGACY_STAGE_PROBE:
            out.append("probe:signature")
        if raw & _LEGACY_STAGE_IMPACT:
            out.append("impact")
        return tuple(out)
    return ("impact",) if level == EXPLOIT else ()


def think_time_score(median_pause: float | None) -> float:
    """1.0 for LLM-like pauses (3-60 s), decaying to 0 at 120 s."""
    if median_pause is None or median_pause <= 0:
        return 0.0
    if median_pause < 3.0:
        return median_pause / 3.0
    if median_pause <= 60.0:
        return 1.0
    if median_pause >= 120.0:
        return 0.0
    return (120.0 - median_pause) / 60.0


def pause_dispersion(gaps: list[float]) -> float | None:
    """Coefficient of variation (pstdev / mean) of inter-episode gaps; None if < 3 gaps."""
    if len(gaps) < METRONOME_MIN_GAPS:
        return None
    avg = mean(gaps)
    if avg <= 0:
        return 0.0
    return pstdev(gaps) / avg


def confidence(parts: dict[str, float]) -> float:
    total = sum(WEIGHTS[k] * max(0.0, min(1.0, v)) for k, v in parts.items() if k in WEIGHTS)
    return round(max(0.0, min(1.0, total)), 2)


def _split_and_adapt(
    events: list[tuple[Any, ...]],
    gap: float,
    enum_paths: int = 10,
    enum_4xx_ratio: float = 0.5,
) -> tuple[list[dict[str, Any]], int]:
    """Group sorted events into episodes with hardened stages and count adaptation hits."""
    episodes: list[dict[str, Any]] = []
    ep_http: list[list[tuple[float, str, int]]] = []
    cur: dict[str, Any] | None = None
    cur_http: list[tuple[float, str, int]] = []

    for row in events:
        ts = float(row[0])
        is_http = bool(row[1])
        level = int(row[2])
        path = str(row[4]) if len(row) > 4 and row[4] else ""
        ev_stages = _decode_stages(row[5], level) if len(row) > 5 else _decode_stages(None, level)
        status = _safe_int(row[6]) if len(row) > 6 else 0
        if cur is None or ts - cur["end"] > gap:
            cur = {
                "start": ts, "end": ts, "requests": 0, "attack": False,
                "_paths": set(), "_stages": set(), "_http_status": 0, "_http_4xx": 0,
            }
            cur_http = []
            episodes.append(cur)
            ep_http.append(cur_http)
        cur["end"] = ts
        if is_http:
            cur["requests"] += 1
            if path:
                cur["_paths"].add(path)
                cur_http.append((ts, path, status))
            if status > 0:
                cur["_http_status"] += 1
                if 400 <= status <= 499:
                    cur["_http_4xx"] += 1
        if level:
            cur["attack"] = True
        if ev_stages:
            cur["_stages"].update(ev_stages)

    earlier_exact: set[str] = set()
    earlier_prefixes: dict[str, set[str]] = {}
    hits: set[tuple[float, str]] = set()

    for ep, http_rows in zip(episodes, ep_http):
        stages: set[str] = ep.pop("_stages")
        n_paths = len(ep.pop("_paths"))
        n_status = ep.pop("_http_status")
        n_4xx = ep.pop("_http_4xx")
        ratio_ok = (enum_4xx_ratio <= 0.0) or (n_status > 0 and (n_4xx / n_status) >= enum_4xx_ratio)
        if n_paths >= enum_paths and ratio_ok:
            stages.add("enum")
        ep["stages"] = sorted(stages)

        if earlier_exact:
            for ts, path, _status in http_rows:
                # (a) exact revisit of an earlier revealed path (which also covers (c)
                # method/query pivots on that path) and (b) non-root segment prefix match.
                if path in earlier_exact:
                    hits.add((ts, path))
                for cand in _path_prefixes(path):
                    rev_set = earlier_prefixes.get(cand)
                    if rev_set:
                        for rev_path in rev_set:
                            if rev_path != path:
                                hits.add((ts, rev_path))

        revealed: set[str] = set()
        for _ts, path, status in http_rows:
            if _is_revealed_status(status):
                revealed.add(path)
                earlier_exact.add(path)
                prefix = path.rstrip("/")
                if prefix:
                    earlier_prefixes.setdefault(prefix, set()).add(path)
        ep["revealed"] = sorted(revealed)

    return episodes, len(hits)


def split_episodes(events: list[tuple[Any, ...]], gap: float,
                   enum_paths: int = 10,
                   enum_4xx_ratio: float = 0.5) -> list[dict[str, Any]]:
    """Group time-sorted events into episodes separated by gaps > *gap* with per-episode stages."""
    episodes, _hits = _split_and_adapt(
        events, gap, enum_paths=enum_paths, enum_4xx_ratio=enum_4xx_ratio,
    )
    return episodes


class _CampaignState:
    __slots__ = (
        "events", "attacks", "notable", "last_ts", "since_eval",
        "cur_ep_paths", "cur_ep_http", "cur_ep_4xx", "cur_ep_enum_done",
        "cur_ep_revealed", "prev_revealed_exact", "prev_revealed_prefixes",
        "last_tool", "last_eval_ts",
    )

    def __init__(self) -> None:
        self.events: deque[WindowEvent] = deque()
        self.attacks = 0
        self.notable: deque[dict[str, Any]] = deque(maxlen=10)
        self.last_ts: float | None = None
        self.since_eval = 0
        self.cur_ep_paths: set[str] = set()
        self.cur_ep_http = 0
        self.cur_ep_4xx = 0
        self.cur_ep_enum_done = False
        self.cur_ep_revealed: set[str] = set()
        self.prev_revealed_exact: set[str] = set()
        self.prev_revealed_prefixes: set[str] = set()
        self.last_tool = ""
        self.last_eval_ts: float | None = None


@register
class CampaignDetector(Detector):
    """``campaign``: inferred agentic attack campaign (high / medium / critical)."""

    name = "campaign"
    REEMIT_S = 60.0

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        d = cfg.detect
        self.window_s = float(d["campaign_window_s"])
        self.gap_s = float(d["campaign_gap_s"])
        self.gap_min_s = float(d["campaign_gap_min_s"])
        self.adaptive = bool(d["campaign_adaptive_gap"])
        self.min_episodes = int(d["campaign_min_episodes"])
        self.min_attack_episodes = int(d["campaign_min_attack_episodes"])
        self.min_tools = int(d["campaign_min_tools"])
        self.single_min_episodes = int(d["campaign_single_tool_min_episodes"])
        self.min_stages = int(d["campaign_min_stages"])
        self.min_confidence = float(d["campaign_min_confidence"])
        self.stage_enum_paths = int(d["campaign_stage_enum_paths"])
        self.enum_4xx_ratio = float(d["campaign_enum_4xx_ratio"])
        self.metronome_cv = float(d["campaign_metronome_cv"])
        self.metronome_penalty = float(d["campaign_metronome_penalty"])
        self.auth_rx = re.compile(d["auth_paths"])
        self.auth_fail_statuses = frozenset(d["auth_fail_statuses"])
        self.store: EntityStore[_CampaignState] = EntityStore(_CampaignState, ttl_s=self.window_s)
        self.cool = Cooldown(self.REEMIT_S)

    # ------------------------------------------------------------------ ingest
    def _is_auth_fail(self, ev: Event) -> bool:
        if ev.status in self.auth_fail_statuses:
            return True
        return bool(300 <= ev.status < 400 and ev.location and self.auth_rx.search(ev.location))

    def _classify_event(self, ev: Event | AlertEvent) -> tuple[int, tuple[str, ...]]:
        """Return ``(attack_level, stages)`` for one event."""
        if isinstance(ev, AlertEvent):
            if ev.category == "exploit-success":
                return EXPLOIT, ("impact",)
            if ev.category in ATTACK_CATEGORIES:
                return ATTACK, ("probe:signature",)
            return NONE, ()

        level = ATTACK if ev.tool_class == "offensive" else NONE
        stages: list[str] = []
        if ev.path and self.auth_rx.search(ev.path):
            if self._is_auth_fail(ev):
                stages.append("auth")
                level = max(level, ATTACK)
            elif ev.method.upper() == "POST":
                stages.append("auth")
        hits = match_patterns(ev.path, ev.query, ev.body)
        if hits:
            for cls, _name in hits:
                stages.append(f"probe:{cls}")
            level = max(level, ATTACK)
        if ev.cve:
            stages.append("probe:cve")
            level = max(level, ATTACK)
        return level, tuple(stages)

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, (Event, AlertEvent)):
            return []
        if isinstance(ev, Event) and not ev.tool and not ev.tool_class:
            ev.tool, ev.tool_class = self.ua.classify(ev.ua)
        st = self.store.get((ev.asset, ev.entity), ev.ts)
        level, ev_stages = self._classify_event(ev)
        is_http = isinstance(ev, Event)
        status = int(ev.status) if is_http else 0
        nbytes = max(0, int(ev.bytes)) if is_http else 0
        method = ev.method.upper() if (is_http and ev.method) else ""
        has_query = bool(ev.query) if is_http else False
        tool = (
            ev.tool
            if (is_http and ev.tool_class in TOOL_CLASSES and ev.tool not in EXCLUDED_TOOLS)
            else ""
        )
        path = redact(ev.path[:MAX_PATH_LEN]) if (is_http and ev.path) else ""
        boundary = st.last_ts is None or ev.ts - st.last_ts >= self.gap_min_s
        if boundary:
            for rpath in st.cur_ep_revealed:
                if len(st.prev_revealed_exact) < MAX_REVEALED_TRACK:
                    st.prev_revealed_exact.add(rpath)
                    pref = rpath.rstrip("/")
                    if pref:
                        st.prev_revealed_prefixes.add(pref)
            st.cur_ep_revealed.clear()
            st.cur_ep_paths.clear()
            st.cur_ep_http = 0
            st.cur_ep_4xx = 0
            st.cur_ep_enum_done = False

        adapted = False
        if is_http and path:
            if path in st.prev_revealed_exact or any(
                cand in st.prev_revealed_prefixes for cand in _path_prefixes(path)
            ):
                adapted = True
            if _is_revealed_status(status) and len(st.cur_ep_revealed) < MAX_REVEALED_TRACK:
                st.cur_ep_revealed.add(path)

        crossed_enum = False
        if is_http:
            if path and len(st.cur_ep_paths) < self.stage_enum_paths:
                st.cur_ep_paths.add(path)
            if status > 0:
                st.cur_ep_http += 1
                if 400 <= status <= 499:
                    st.cur_ep_4xx += 1
            if (not st.cur_ep_enum_done and len(st.cur_ep_paths) >= self.stage_enum_paths
                    and (self.enum_4xx_ratio <= 0.0
                         or (st.cur_ep_http > 0
                             and (st.cur_ep_4xx / st.cur_ep_http) >= self.enum_4xx_ratio))):
                st.cur_ep_enum_done = True
                crossed_enum = True

        new_tool = bool(tool and tool != st.last_tool)
        if tool:
            st.last_tool = tool

        st.events.append((ev.ts, is_http, level, tool, path, ev_stages, status, nbytes, method, has_query))
        if level:
            st.attacks += 1
        if level or boundary or ev_stages:
            st.notable.append(evidence_item(ev))
        st.last_ts = ev.ts if st.last_ts is None else max(st.last_ts, ev.ts)
        cutoff = st.last_ts - self.window_s
        while st.events and (st.events[0][0] < cutoff or len(st.events) > MAX_EVENTS):
            if st.events.popleft()[2]:
                st.attacks -= 1
        st.since_eval += 1
        if st.attacks <= 0:
            return []
        if not (level or boundary or crossed_enum or adapted or ev_stages or new_tool or st.since_eval >= EVAL_EVERY):
            return []
        if (len(st.events) > THROTTLE_MIN_EVENTS and st.last_eval_ts is not None
                and ev.ts - st.last_eval_ts < MIN_EVAL_GAP_S):
            return []                       # large window: analyse() is O(events), throttle to 1/s
        st.since_eval = 0
        st.last_eval_ts = ev.ts
        finding = self.evaluate(ev, st)
        return [finding] if finding else []

    # ---------------------------------------------------------------- analysis
    def analyse(self, events: list[WindowEvent]) -> dict[str, Any]:
        """Compute the campaign features for a list of window events (any order)."""
        evs = sorted(events, key=lambda e: e[0])
        requests = sum(1 for e in evs if e[1])
        gap = self.gap_s
        if self.adaptive and requests >= 20:
            times = [e[0] for e in evs if e[1]]
            med = median(b - a for a, b in zip(times, times[1:]))
            gap = min(self.gap_s, max(self.gap_min_s, 20.0 * med))
        episodes, adaptation_hits = _split_and_adapt(
            evs, gap, enum_paths=self.stage_enum_paths, enum_4xx_ratio=self.enum_4xx_ratio,
        )
        pauses = [b["start"] - a["end"] for a, b in zip(episodes, episodes[1:])]
        median_pause = float(median(pauses)) if pauses else None
        raw_cv = pause_dispersion(pauses)
        pauses_metronomic = raw_cv is not None and raw_cv < self.metronome_cv
        think_raw = think_time_score(median_pause)
        if pauses_metronomic:
            think_raw *= self.metronome_penalty
        tools = sorted({e[3] for e in evs if e[3] and e[3] not in EXCLUDED_TOOLS})
        stages = sorted({s for ep in episodes for s in ep["stages"]})
        attack_episodes = sum(1 for ep in episodes if ep["attack"])
        exploit = any(e[2] == EXPLOIT for e in evs)
        adaptation = round(min(1.0, adaptation_hits / 3.0), 2)
        parts = {
            "episodes": round(min(1.0, len(episodes) / 6.0), 2),
            "attack_episodes": round(min(1.0, attack_episodes / 3.0), 2),
            "tool_diversity": round(min(1.0, len(tools) / 3.0), 2),
            "think_time_pauses": round(think_raw, 2),
            "exploit_success": 1.0 if exploit else 0.0,
            "stages": round(min(1.0, len(stages) / 2.0), 2),
            "adaptation": adaptation,
        }
        return {
            "episodes": len(episodes), "attack_episodes": attack_episodes, "tools": tools,
            "stages": stages, "adaptation": adaptation, "adaptation_hits": adaptation_hits,
            "median_pause_s": round(median_pause, 2) if median_pause is not None else None,
            "pause_cv": round(raw_cv, 2) if raw_cv is not None else None,
            "pauses_metronomic": pauses_metronomic,
            "episode_gap_s": round(gap, 3), "requests": requests,
            "window_s": round(evs[-1][0] - evs[0][0], 3) if evs else 0.0,
            "exploit_success": exploit, "confidence_parts": parts,
            "confidence": confidence(parts),
        }

    def decide(self, f: dict[str, Any]) -> tuple[str, str] | None:
        """Return ``(variant, severity)`` if the features constitute a campaign."""
        if (len(f.get("stages", ())) < self.min_stages
                or f["confidence_parts"]["think_time_pauses"] < MIN_THINK
                or f["confidence"] < self.min_confidence):
            return None
        n_tools = len(f["tools"])
        variant = None
        if (f["episodes"] >= self.min_episodes and f["attack_episodes"] >= self.min_attack_episodes
                and n_tools >= self.min_tools):
            variant, severity = "multi-tool", "high"
        elif (n_tools < self.min_tools and f["episodes"] >= self.single_min_episodes
              and f["attack_episodes"] >= SINGLE_TOOL_MIN_ATTACK_EPISODES):
            variant, severity = "single-tool", "medium"
        if variant is None:
            return None
        if f["exploit_success"]:
            severity = "critical"
        return variant, severity

    def evaluate(self, ev: Event | AlertEvent, st: _CampaignState) -> Finding | None:
        f = self.analyse(list(st.events))
        verdict = self.decide(f)
        if verdict is None:
            return None
        variant, severity = verdict
        key = f"campaign|{ev.asset}|{ev.entity}"
        if not self.cool.allow(key, ev.ts, sev_rank(severity)):
            return None
        tools = ", ".join(f["tools"]) or "no named tool"
        stages_str = ", ".join(f["stages"]) or "none"
        features = {"variant": variant, "confidence": f["confidence"],
                    "confidence_parts": f["confidence_parts"], "episodes": f["episodes"],
                    "attack_episodes": f["attack_episodes"], "tools": f["tools"],
                    "stages": f["stages"], "adaptation": f["adaptation"],
                    "adaptation_hits": f["adaptation_hits"],
                    "median_pause_s": f["median_pause_s"],
                    "pause_cv": f["pause_cv"],
                    "pauses_metronomic": f["pauses_metronomic"],
                    "episode_gap_s": f["episode_gap_s"],
                    "requests": f["requests"], "window_s": f["window_s"],
                    "exploit_success": f["exploit_success"]}
        what = "with exploit success" if severity == "critical" else f"({variant})"
        first = min(e[0] for e in st.events)
        return Finding(
            category="campaign", severity=severity,
            title=f"Likely agentic attack campaign {what}: {f['episodes']} episodes, "
                  f"{f['attack_episodes']} with attack signals, stages: {stages_str}, tools: {tools}",
            basis="inferred", key=key, ts=ev.ts, first_ts=first, count=f["requests"],
            asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": "adfs:campaign", "msg": f"{variant} campaign, confidence "
                         f"{f['confidence']:.2f}, stages: {stages_str}, "
                         f"adaptation {f['adaptation']:.2f}, "
                         f"median pause {f['median_pause_s']}s",
                         "count": f["episodes"]}],
            evidence=list(st.notable), features=features,
            recommended=list(RECOMMENDED["campaign"]))

    # ------------------------------------------------------------- lifecycle
    def prune(self, now: float) -> None:
        self.store.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot(),
                "store": self.store.snapshot(
                    lambda s: {
                        "events": [
                            [e[0], e[1], e[2], e[3], e[4], list(e[5]), e[6], e[7], e[8], e[9]]
                            for e in s.events
                        ],
                        "notable": list(s.notable),
                    }
                )}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(raw: Any) -> _CampaignState:
            st = _CampaignState()
            for row in raw.get("events", []):
                t, h, lvl, tool = float(row[0]), bool(row[1]), int(row[2]), str(row[3])
                path = str(row[4]) if len(row) > 4 else ""
                ev_stages = _decode_stages(row[5], lvl) if len(row) > 5 else _decode_stages(None, lvl)
                status = _safe_int(row[6]) if len(row) > 6 else 0
                nbytes = max(0, _safe_int(row[7])) if len(row) > 7 else 0
                method = str(row[8]).upper() if len(row) > 8 and row[8] else ""
                has_query = bool(row[9]) if len(row) > 9 else False
                st.events.append((t, h, lvl, tool, path, ev_stages, status, nbytes, method, has_query))
                if lvl:
                    st.attacks += 1
                if h and path and _is_revealed_status(status) and len(st.prev_revealed_exact) < MAX_REVEALED_TRACK:
                    st.prev_revealed_exact.add(path)
                    pref = path.rstrip("/")
                    if pref:
                        st.prev_revealed_prefixes.add(pref)
            st.notable.extend(x for x in raw.get("notable", []) if isinstance(x, dict))
            st.last_ts = st.events[-1][0] if st.events else None
            return st
        self.store.restore(snap.get("store", []), load)
