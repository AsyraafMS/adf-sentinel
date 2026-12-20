"""Detector interface and registry.

A detector is a small stateful object fed one normalised event at a time, in event-time
order (give or take the allowed lateness). It returns zero or more :class:`Finding`. It must:

* use only the event's timestamp, never the wall clock (``tick(now)`` receives "now");
* keep bounded state (see :mod:`adf_sentinel.state`) and implement ``prune``;
* be able to ``snapshot()`` to JSON-safe data and ``restore()`` from it, so ``run --resume``
  continues where it left off;
* never raise on odd input.

To add a detector: subclass :class:`Detector`, decorate with :func:`register`, import the
module in ``adf_sentinel/detectors/__init__.py`` and add it to ``ORDER`` below.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable

from adf_sentinel.model import AlertEvent, Event, Finding, LivenessEvent

if TYPE_CHECKING:
    from adf_sentinel.config import Config
    from adf_sentinel.detectors.fingerprint import UATable

AnyEvent = Event | AlertEvent | LivenessEvent

# Evaluation order matters: campaign consumes annotations produced earlier.
ORDER = (
    "tool-fingerprint",
    "signature",
    "patterns",
    "cve",
    "recon",
    "distributed",
    "automation",
    "auth-abuse",
    "campaign",
    "sensor-health",
)

RECOMMENDED: dict[str, list[str]] = {
    "tool-fingerprint": ["Check whether this client is an authorised scanner or test job."],
    "recon": ["Review the source's request log for follow-up exploitation attempts.",
              "Consider rate limiting or blocking the source at the edge if not authorised."],
    "automation": ["Confirm whether the source is an authorised API client, integration, or health check "
                   "before treating it as hostile.",
                   "If unexpected, review the source's request paths, authentication state, and User-Agent "
                   "for automated scraping or probing."],
    "auth-guessing": ["Check the targeted accounts for lockouts or unusual sessions.",
                      "Consider rate limiting the login endpoint for this source."],
    "auth-spray": ["Identify the usernames targeted and enforce MFA / reset where needed.",
                   "Consider blocking the source and watching for the same pattern elsewhere."],
    "auth-success-after-failures": ["Treat the account that logged in as possibly compromised: "
                                    "review its session, revoke tokens, reset credentials.",
                                    "Block the source and review actions taken after login."],
    "attack-attempt": ["Inspect the matched request/response and confirm whether the target is vulnerable."],
    "signature": ["Inspect the matched request/response and confirm whether the target is vulnerable."],
    "exploit-success": ["Assume compromise of the asset: isolate it, preserve logs and memory, "
                        "and start incident response.", "Block the source immediately."],
    "vuln-confirmed": ["Patch or mitigate the confirmed vulnerability; check for follow-up access."],
    "campaign": ["An automated agent appears to be working this target: review the full "
                 "request timeline for the source.",
                 "Block or challenge the source; check for successful auth or exploit evidence.",
                 "Look for the same behaviour from other sources (agents rotate IPs)."],
    "sensor-health": ["Check that Suricata is running and still sees traffic (eve.json growing, "
                      "capture interface up)."],
}


class Detector:
    """Base class: override what you need."""

    name: str = ""

    def __init__(self, cfg: "Config", ua: "UATable"):
        self.cfg = cfg
        self.ua = ua

    def observe(self, ev: AnyEvent) -> list[Finding]:
        """Consume one event; return findings."""
        return []

    def tick(self, now: float) -> list[Finding]:
        """Periodic hook with the current time (event time in replay, wall time live)."""
        return []

    def prune(self, now: float) -> None:
        """Drop idle state older than the detector's windows."""

    def snapshot(self) -> dict[str, Any]:
        return {}

    def restore(self, snap: dict[str, Any]) -> None:
        """Inverse of :meth:`snapshot`; tolerate missing or malformed data."""


REGISTRY: dict[str, Callable[..., Detector]] = {}


def register(cls: type[Detector]) -> type[Detector]:
    """Class decorator adding a detector to :data:`REGISTRY` under ``cls.name``."""
    if not cls.name:
        raise ValueError("detector needs a name")
    REGISTRY[cls.name] = cls
    return cls


def build_detectors(cfg: "Config", ua: "UATable") -> list[Detector]:
    """Instantiate every registered detector in :data:`ORDER`."""
    return [REGISTRY[name](cfg, ua) for name in ORDER if name in REGISTRY]
