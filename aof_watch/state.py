"""Bounded per-entity state with TTL pruning and LRU eviction.

Detectors keep a small state object per ``(asset, entity)``. :class:`EntityStore` bounds the
number of tracked keys (least-recently-seen evicted first) and drops keys that have been idle
longer than a TTL in event time, so memory stays flat no matter how many clients an attacker
spoofs. Windows inside a state are ``collections.deque`` with ``maxlen``.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from typing import Any, Callable, Generic, Iterator, TypeVar

S = TypeVar("S")


class EntityStore(Generic[S]):
    """``key -> state`` with ``last_seen`` (event time), TTL pruning and a size cap."""

    def __init__(self, factory: Callable[[], S], ttl_s: float, max_keys: int = 20000):
        self.factory = factory
        self.ttl_s = float(ttl_s)
        self.max_keys = int(max_keys)
        self._data: OrderedDict[tuple[str, ...], tuple[float, S]] = OrderedDict()
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: tuple[str, ...]) -> bool:
        return key in self._data

    def get(self, key: tuple[str, ...], ts: float) -> S:
        """Return the state for *key* (creating it), marking it seen at *ts*."""
        entry = self._data.pop(key, None)
        if entry is None:
            state = self.factory()
            last = ts
        else:
            last, state = entry
            last = max(last, ts)
        self._data[key] = (last, state)
        while len(self._data) > self.max_keys:
            self._data.popitem(last=False)
            self.evicted += 1
        return state

    def peek(self, key: tuple[str, ...]) -> S | None:
        entry = self._data.get(key)
        return entry[1] if entry else None

    def items(self) -> Iterator[tuple[tuple[str, ...], S]]:
        for key, (_, state) in list(self._data.items()):
            yield key, state

    def prune(self, now: float) -> int:
        """Drop keys idle for more than ``ttl_s`` before *now*; return how many."""
        cutoff = now - self.ttl_s
        dead = [k for k, (last, _) in self._data.items() if last < cutoff]
        for k in dead:
            del self._data[k]
        return len(dead)

    def snapshot(self, dump: Callable[[S], Any]) -> list[Any]:
        return [[list(k), last, dump(state)] for k, (last, state) in self._data.items()]

    def restore(self, rows: list[Any], load: Callable[[Any], S]) -> None:
        self._data.clear()
        for row in rows or []:
            try:
                key, last, raw = row
                self._data[tuple(str(x) for x in key)] = (float(last), load(raw))
            except (TypeError, ValueError, KeyError):
                continue


def trim_window(window: deque, cutoff: float) -> None:
    """Pop items whose first element (a timestamp) is older than *cutoff*.

    Events can arrive slightly out of order (within the allowed lateness), so we only trim
    from the left while the head is old; a late item in the middle is harmless.
    """
    while window and window[0][0] < cutoff:
        window.popleft()


class Cooldown:
    """Re-emit limiter: allow a key once, again on severity raise, or after ``interval_s``."""

    def __init__(self, interval_s: float, max_keys: int = 50000):
        self.interval_s = float(interval_s)
        self.max_keys = max_keys
        self._last: OrderedDict[str, tuple[float, int]] = OrderedDict()

    def allow(self, key: str, ts: float, rank: int = 0) -> bool:
        prev = self._last.get(key)
        if prev is not None and rank <= prev[1] and ts - prev[0] < self.interval_s:
            return False
        self._last.pop(key, None)
        self._last[key] = (ts, max(rank, prev[1]) if prev and ts - prev[0] < self.interval_s else rank)
        while len(self._last) > self.max_keys:
            self._last.popitem(last=False)
        return True

    def prune(self, now: float) -> int:
        """Drop cooldown entries whose interval has expired."""
        cutoff = now - self.interval_s
        dead = [k for k, (t, _) in self._last.items() if t <= cutoff]
        for k in dead:
            del self._last[k]
        return len(dead)

    def snapshot(self) -> dict[str, list[float]]:
        return {k: [t, r] for k, (t, r) in self._last.items()}

    def restore(self, snap: dict[str, Any]) -> None:
        self._last = OrderedDict((str(k), (float(v[0]), int(v[1]))) for k, v in (snap or {}).items())
