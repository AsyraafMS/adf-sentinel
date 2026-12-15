"""Campaign detection: "an LLM agent is working this target" (basis = inferred).

An agentic attacker alternates between *acting* (a burst of requests from a tool) and
*thinking* (an LLM call that reads the output and plans the next step). Per (asset, entity)
we keep every event of the last ``campaign_window_s`` seconds and look at that rhythm.

Episodes
    Runs of activity separated by a gap longer than the *episode gap*. The gap defaults to
    ``campaign_gap_s``. With ``campaign_adaptive_gap`` and >= 20 requests in the window it is
    clamped to ``min(campaign_gap_s, max(campaign_gap_min_s, 20 x median request gap))``:
    a fast scanner's own tempo (median gap of milliseconds) shrinks the gap towards
    ``campaign_gap_min_s`` so its think-pauses still separate episodes, while a slow client
    never stretches it beyond the default.
Attack episodes
    Episodes containing an attack signal: a Suricata signature in the attack categories
    (attack-attempt / vuln-confirmed / exploit-success) or a request whose User-Agent is an
    *offensive* tool.
Tools
    Distinct offensive or scripted User-Agent fingerprints (curl, python-requests, nuclei…).

Firing (evaluated when an attack signal arrives, when a gap >= ``campaign_gap_min_s`` may
open a new episode, or every 200 events):

* **multi-tool / high**: episodes >= ``campaign_min_episodes`` and attack episodes >=
  ``campaign_min_attack_episodes`` and tools >= ``campaign_min_tools``.
* **single-tool / medium**: tools < ``campaign_min_tools``, episodes >=
  ``campaign_single_tool_min_episodes``, attack episodes >= 3 **and** the median pause looks
  like machine think-time (``think_time_pauses`` >= 0.5, i.e. median pause <= 90 s). The last
  clause keeps a human re-running one tool every few minutes out.
* **critical**: either variant holds and an ``exploit-success`` signature for the entity is
  in the window.

Confidence (0..1, two decimals) is a weighted sum of capped parts, each in [0, 1]:

=====================  ======  ==========================================================
part                   weight  value
=====================  ======  ==========================================================
episodes               0.20    min(1, episodes / 6)
attack_episodes        0.30    min(1, attack_episodes / 3)
tool_diversity         0.20    min(1, tools / 3)
think_time_pauses      0.20    1.0 if 3 s <= median pause <= 60 s; linear to 0 at 120 s;
                               pause / 3 below 3 s; 0 with no pauses
exploit_success        0.10    1.0 if an exploit-success signature is in the window
=====================  ======  ==========================================================

A plain busy day — bursts from one non-offensive client with no attack signals — never
fires: attack episodes are mandatory in every variant.
"""

from __future__ import annotations

from collections import deque
from statistics import median
from typing import Any

from aof_watch.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from aof_watch.detectors.fingerprint import TOOL_CLASSES
from aof_watch.model import ATTACK_CATEGORIES, AlertEvent, Event, Finding, evidence_item, sev_rank
from aof_watch.state import Cooldown, EntityStore

WEIGHTS = {"episodes": 0.20, "attack_episodes": 0.30, "tool_diversity": 0.20,
           "think_time_pauses": 0.20, "exploit_success": 0.10}
SINGLE_TOOL_MIN_ATTACK_EPISODES = 3
SINGLE_TOOL_MIN_THINK = 0.5
EVAL_EVERY = 200
MAX_EVENTS = 20_000

# attack levels stored per event
NONE, ATTACK, EXPLOIT = 0, 1, 2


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


def confidence(parts: dict[str, float]) -> float:
    total = sum(WEIGHTS[k] * max(0.0, min(1.0, v)) for k, v in parts.items() if k in WEIGHTS)
    return round(max(0.0, min(1.0, total)), 2)


def split_episodes(events: list[tuple[float, bool, int, str]], gap: float) -> list[dict[str, Any]]:
    """Group time-sorted events into episodes separated by gaps > *gap*."""
    episodes: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for ts, is_http, level, _tool in events:
        if cur is None or ts - cur["end"] > gap:
            cur = {"start": ts, "end": ts, "requests": 0, "attack": False}
            episodes.append(cur)
        cur["end"] = ts
        cur["requests"] += 1 if is_http else 0
        if level:
            cur["attack"] = True
    return episodes


class _CampaignState:
    __slots__ = ("events", "attacks", "notable", "last_ts", "since_eval")

    def __init__(self) -> None:
        self.events: deque[tuple[float, bool, int, str]] = deque()
        self.attacks = 0
        self.notable: deque[dict[str, Any]] = deque(maxlen=10)
        self.last_ts: float | None = None
        self.since_eval = 0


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
        self.store: EntityStore[_CampaignState] = EntityStore(_CampaignState, ttl_s=self.window_s)
        self.cool = Cooldown(self.REEMIT_S)

    # ------------------------------------------------------------------ ingest
    @staticmethod
    def _signal(ev: Event | AlertEvent) -> int:
        if isinstance(ev, AlertEvent):
            if ev.category == "exploit-success":
                return EXPLOIT
            return ATTACK if ev.category in ATTACK_CATEGORIES else NONE
        return ATTACK if ev.tool_class == "offensive" else NONE

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, (Event, AlertEvent)):
            return []
        if isinstance(ev, Event) and not ev.tool and not ev.tool_class:
            ev.tool, ev.tool_class = self.ua.classify(ev.ua)
        st = self.store.get((ev.asset, ev.entity), ev.ts)
        level = self._signal(ev)
        tool = ev.tool if (isinstance(ev, Event) and ev.tool_class in TOOL_CLASSES) else ""
        boundary = st.last_ts is None or ev.ts - st.last_ts >= self.gap_min_s
        st.events.append((ev.ts, isinstance(ev, Event), level, tool))
        if level:
            st.attacks += 1
        if level or boundary:
            st.notable.append(evidence_item(ev))
        st.last_ts = ev.ts if st.last_ts is None else max(st.last_ts, ev.ts)
        cutoff = st.last_ts - self.window_s
        while st.events and (st.events[0][0] < cutoff or len(st.events) > MAX_EVENTS):
            if st.events.popleft()[2]:
                st.attacks -= 1
        st.since_eval += 1
        if st.attacks <= 0:
            return []
        if not (level or boundary or st.since_eval >= EVAL_EVERY):
            return []
        st.since_eval = 0
        finding = self.evaluate(ev, st)
        return [finding] if finding else []

    # ---------------------------------------------------------------- analysis
    def analyse(self, events: list[tuple[float, bool, int, str]]) -> dict[str, Any]:
        """Compute the campaign features for a list of window events (any order)."""
        evs = sorted(events, key=lambda e: e[0])
        requests = sum(1 for e in evs if e[1])
        gap = self.gap_s
        if self.adaptive and requests >= 20:
            times = [e[0] for e in evs if e[1]]
            med = median(b - a for a, b in zip(times, times[1:]))
            gap = min(self.gap_s, max(self.gap_min_s, 20.0 * med))
        episodes = split_episodes(evs, gap)
        pauses = [b["start"] - a["end"] for a, b in zip(episodes, episodes[1:])]
        median_pause = float(median(pauses)) if pauses else None
        tools = sorted({e[3] for e in evs if e[3]})
        attack_episodes = sum(1 for ep in episodes if ep["attack"])
        exploit = any(e[2] == EXPLOIT for e in evs)
        parts = {
            "episodes": round(min(1.0, len(episodes) / 6.0), 2),
            "attack_episodes": round(min(1.0, attack_episodes / 3.0), 2),
            "tool_diversity": round(min(1.0, len(tools) / 3.0), 2),
            "think_time_pauses": round(think_time_score(median_pause), 2),
            "exploit_success": 1.0 if exploit else 0.0,
        }
        return {
            "episodes": len(episodes), "attack_episodes": attack_episodes, "tools": tools,
            "median_pause_s": round(median_pause, 2) if median_pause is not None else None,
            "episode_gap_s": round(gap, 3), "requests": requests,
            "window_s": round(evs[-1][0] - evs[0][0], 3) if evs else 0.0,
            "exploit_success": exploit, "confidence_parts": parts,
            "confidence": confidence(parts),
        }

    def decide(self, f: dict[str, Any]) -> tuple[str, str] | None:
        """Return ``(variant, severity)`` if the features constitute a campaign."""
        n_tools = len(f["tools"])
        variant = None
        if (f["episodes"] >= self.min_episodes and f["attack_episodes"] >= self.min_attack_episodes
                and n_tools >= self.min_tools):
            variant, severity = "multi-tool", "high"
        elif (n_tools < self.min_tools and f["episodes"] >= self.single_min_episodes
              and f["attack_episodes"] >= SINGLE_TOOL_MIN_ATTACK_EPISODES
              and f["confidence_parts"]["think_time_pauses"] >= SINGLE_TOOL_MIN_THINK):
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
        features = {"variant": variant, "confidence": f["confidence"],
                    "confidence_parts": f["confidence_parts"], "episodes": f["episodes"],
                    "attack_episodes": f["attack_episodes"], "tools": f["tools"],
                    "median_pause_s": f["median_pause_s"], "episode_gap_s": f["episode_gap_s"],
                    "requests": f["requests"], "window_s": f["window_s"],
                    "exploit_success": f["exploit_success"]}
        what = "with exploit success" if severity == "critical" else f"({variant})"
        first = min(e[0] for e in st.events)
        return Finding(
            category="campaign", severity=severity,
            title=f"Likely agentic attack campaign {what}: {f['episodes']} episodes, "
                  f"{f['attack_episodes']} with attack signals, tools: {tools}",
            basis="inferred", key=key, ts=ev.ts, first_ts=first, count=f["requests"],
            asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": "aofw:campaign", "msg": f"{variant} campaign, confidence "
                         f"{f['confidence']:.2f}, median pause {f['median_pause_s']}s",
                         "count": f["episodes"]}],
            evidence=list(st.notable), features=features,
            recommended=list(RECOMMENDED["campaign"]))

    # ------------------------------------------------------------- lifecycle
    def prune(self, now: float) -> None:
        self.store.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot(),
                "store": self.store.snapshot(lambda s: {"events": [list(e) for e in s.events],
                                                        "notable": list(s.notable)})}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(raw: Any) -> _CampaignState:
            st = _CampaignState()
            for t, h, lvl, tool in raw.get("events", []):
                st.events.append((float(t), bool(h), int(lvl), str(tool)))
                if int(lvl):
                    st.attacks += 1
            st.notable.extend(x for x in raw.get("notable", []) if isinstance(x, dict))
            st.last_ts = st.events[-1][0] if st.events else None
            return st
        self.store.restore(snap.get("store", []), load)
