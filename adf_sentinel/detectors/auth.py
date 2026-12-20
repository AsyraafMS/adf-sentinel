"""Authentication abuse: guessing, spraying, and success after failures.

* A request is an *auth request* when its path matches ``auth_paths``.
* *Failure*: status in ``auth_fail_statuses``, or a 3xx whose Location matches ``auth_paths``
  (the classic "bounce back to /login?error=1").
* *Success*: not a failure, status in ``auth_success_statuses`` and a state-changing method
  (not GET/HEAD/OPTIONS) — so merely loading the login form does not count as "got in".
"""

from __future__ import annotations

import re
from collections import Counter, deque
from typing import Any

from adf_sentinel.detectors.base import RECOMMENDED, AnyEvent, Detector, register
from adf_sentinel.model import Event, Finding, evidence_item, sev_rank
from adf_sentinel.state import Cooldown, EntityStore

READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class _AuthState:
    __slots__ = ("failures", "users", "recent", "paths")

    def __init__(self) -> None:
        self.failures: deque[tuple[float, str, str]] = deque()
        self.users: Counter[str] = Counter()
        self.paths: Counter[str] = Counter()
        self.recent: deque[Event] = deque(maxlen=10)

    def append(self, ts: float, user: str, path: str) -> None:
        self.failures.append((ts, user, path))
        if user:
            self.users[user] += 1
        self.paths[path] += 1

    def trim(self, cutoff: float, maxlen: int) -> None:
        while self.failures and (self.failures[0][0] < cutoff or len(self.failures) > maxlen):
            _, user, path = self.failures.popleft()
            for counter, k in ((self.users, user), (self.paths, path)):
                if not k:
                    continue
                counter[k] -= 1
                if counter[k] <= 0:
                    del counter[k]

    def clear(self) -> None:
        self.failures.clear()
        self.users.clear()
        self.paths.clear()


@register
class AuthDetector(Detector):
    """``auth-guessing`` / ``auth-spray`` (medium), ``auth-success-after-failures`` (high)."""

    name = "auth-abuse"
    REEMIT_S = 60.0
    MAXLEN = 5000

    def __init__(self, cfg, ua):
        super().__init__(cfg, ua)
        d = cfg.detect
        self.rx = re.compile(d["auth_paths"])
        self.window_s = float(d["auth_window_s"])
        self.min_failures = int(d["auth_min_failures"])
        self.min_users = int(d["auth_min_usernames"])
        self.after = int(d["auth_success_after_failures"])
        self.fail_statuses = frozenset(d["auth_fail_statuses"])
        self.ok_statuses = frozenset(d["auth_success_statuses"])
        self.store: EntityStore[_AuthState] = EntityStore(_AuthState, ttl_s=self.window_s * 2)
        self.cool = Cooldown(min(self.REEMIT_S, self.window_s))

    def classify(self, ev: Event) -> str:
        """Return ``"fail"``, ``"success"`` or ``""`` for a request."""
        if not self.rx.search(ev.path):
            return ""
        if ev.status in self.fail_statuses:
            return "fail"
        if 300 <= ev.status < 400 and ev.location and self.rx.search(ev.location):
            return "fail"
        if ev.status in self.ok_statuses and ev.method not in READ_ONLY_METHODS:
            return "success"
        return ""

    def _finding(self, cat: str, sev: str, title: str, ev: Event, st: _AuthState,
                 msg: str) -> Finding:
        failures = len(st.failures)
        users = sorted(st.users)
        return Finding(
            category=cat, severity=sev, title=title, basis="measured",
            key=f"{cat}|{ev.asset}|{ev.entity}", ts=ev.ts,
            first_ts=st.failures[0][0] if st.failures else ev.ts, count=failures,
            asset=ev.asset, src=ev.src, entity=ev.entity,
            detections=[{"rule": f"adfs:{cat}", "msg": msg, "count": failures}],
            evidence=[evidence_item(e) for e in st.recent],
            features={"failures": failures, "distinct_usernames": len(users),
                      "usernames_sample": users[:10], "auth_paths": sorted(st.paths)[:10],
                      "window_s": self.window_s},
            recommended=list(RECOMMENDED[cat]))

    def observe(self, ev: AnyEvent) -> list[Finding]:
        if not isinstance(ev, Event):
            return []
        kind = self.classify(ev)
        if not kind:
            return []
        st = self.store.get((ev.asset, ev.entity), ev.ts)
        st.recent.append(ev)
        st.trim(ev.ts - self.window_s, self.MAXLEN)
        out: list[Finding] = []
        if kind == "fail":
            st.append(ev.ts, ev.user, ev.path)
            n = len(st.failures)
            if n >= self.min_failures and self.cool.allow(f"auth-guessing|{ev.asset}|{ev.entity}", ev.ts):
                out.append(self._finding(
                    "auth-guessing", "medium", f"Credential guessing: {n} failed logins in "
                    f"{int(self.window_s)}s", ev, st, f"{n} auth failures from one source"))
            if len(st.users) >= self.min_users and self.cool.allow(f"auth-spray|{ev.asset}|{ev.entity}", ev.ts):
                out.append(self._finding(
                    "auth-spray", "medium", f"Password spraying: {len(st.users)} usernames failing "
                    f"from one source", ev, st, f"{len(st.users)} distinct usernames failed"))
        elif len(st.failures) >= self.after:
            key = f"auth-success-after-failures|{ev.asset}|{ev.entity}"
            if self.cool.allow(key, ev.ts, sev_rank("high")):
                who = f" as {ev.user}" if ev.user else ""
                out.append(self._finding(
                    "auth-success-after-failures", "high",
                    f"Login succeeded{who} after {len(st.failures)} failures", ev, st,
                    f"success on {ev.path} after {len(st.failures)} failures"))
            st.clear()
        return out

    def prune(self, now: float) -> None:
        self.store.prune(now)

    def snapshot(self) -> dict[str, Any]:
        return {"cool": self.cool.snapshot(),
                "store": self.store.snapshot(lambda s: [list(x) for x in s.failures])}

    def restore(self, snap: dict[str, Any]) -> None:
        self.cool.restore(snap.get("cool", {}))

        def load(rows: Any) -> _AuthState:
            st = _AuthState()
            for t, u, p in rows:
                st.append(float(t), str(u), str(p))
            return st
        self.store.restore(snap.get("store", []), load)
