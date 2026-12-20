"""Notification channels (file, stdout, webhook, slack) and a non-blocking outbox.

Ingestion must never block on a slow webhook or Slack endpoint. :class:`Outbox` queues
``(channel, alert)`` pairs onto a bounded ``queue.Queue`` serviced by worker threads with
exponential backoff retry (default 3 retries: 1 s / 2 s / 4 s). Every delivery, skip
(kill switch), and failure is recorded to ``decisions.jsonl``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, TextIO

from adf_sentinel import __version__
from adf_sentinel.config import NotifyCfg
from adf_sentinel.model import sev_rank
from adf_sentinel.policy import DecisionLog


class DeliveryError(Exception):
    """Raised by a channel when one delivery attempt fails."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every HTTP 3xx redirect rather than following it to an attacker target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, fp)


def _default_http_post(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
    """POST *body* to an https:// URL without following redirects; return HTTP status."""
    if not url.lower().startswith("https://"):
        raise DeliveryError(f"refused non-https URL: {url[:64]}")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            resp.read(4096)
    except urllib.error.HTTPError as exc:
        code, reason = exc.code, exc.reason
        exc.close()
        raise DeliveryError(f"HTTP {code}: {reason}") from None
    except urllib.error.URLError as exc:
        raise DeliveryError(f"connection error: {exc.reason}") from None
    except (OSError, ValueError) as exc:
        raise DeliveryError(str(exc)) from None
    if not 200 <= int(status) < 300:
        raise DeliveryError(f"unexpected HTTP status {status}")
    return int(status)


HttpPoster = Callable[[str, bytes, dict[str, str], float], int]


def sign_payload(secret: str, body: bytes) -> str:
    """Return ``sha256=<hex HMAC-SHA256(secret, body)>``."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _slack_escape(text: Any) -> str:
    s = str(text or "").replace("\r", " ").replace("\n", " ")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def format_slack_text(alert: dict[str, Any]) -> str:
    """Format a compact, mrkdwn-escaped one-line Slack summary for *alert*."""
    sev = _slack_escape(str(alert.get("severity", "info")).upper())
    cat = _slack_escape(alert.get("category", ""))
    atype = _slack_escape(alert.get("type", "new"))
    title = _slack_escape(alert.get("title", ""))
    asset_obj = alert.get("asset") if isinstance(alert.get("asset"), dict) else {}
    src_obj = alert.get("source") if isinstance(alert.get("source"), dict) else {}
    asset = _slack_escape(asset_obj.get("name", "unknown"))
    src = _slack_escape(src_obj.get("ip") or src_obj.get("entity") or "n/a")
    aid = _slack_escape(alert.get("id", ""))
    return f"[{sev}] ({atype}) {cat}: {title} | asset={asset} src={src} id={aid}"


class Channel:
    """Base notification channel."""

    def __init__(self, cfg: NotifyCfg):
        self.cfg = cfg

    @property
    def name(self) -> str:
        return self.cfg.name

    @property
    def type(self) -> str:
        return self.cfg.type

    @property
    def local(self) -> bool:
        return self.cfg.local

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    def matches(self, alert: dict[str, Any]) -> bool:
        if not self.cfg.enabled:
            return False
        if sev_rank(str(alert.get("severity", "info"))) < sev_rank(self.cfg.min_severity):
            return False
        if self.cfg.categories and alert.get("category") not in self.cfg.categories:
            return False
        return True

    def send(self, alert: dict[str, Any]) -> None:
        raise NotImplementedError


class FileChannel(Channel):
    """Append one alert JSON line per delivery to a local JSONL file."""

    def __init__(self, cfg: NotifyCfg):
        super().__init__(cfg)
        self._lock = threading.Lock()

    def send(self, alert: dict[str, Any]) -> None:
        if not self.cfg.path:
            raise DeliveryError("file channel has no path configured")
        line = json.dumps(alert, sort_keys=True) + "\n"
        parent = os.path.dirname(os.path.abspath(self.cfg.path))
        try:
            with self._lock:
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.cfg.path, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
        except OSError as exc:
            raise DeliveryError(str(exc)) from None


class StdoutChannel(Channel):
    """Write one alert JSON line per delivery to stdout (or an injected stream)."""

    def __init__(self, cfg: NotifyCfg, stream: TextIO | None = None):
        super().__init__(cfg)
        self._stream = stream
        self._lock = threading.Lock()

    def send(self, alert: dict[str, Any]) -> None:
        line = json.dumps(alert, sort_keys=True) + "\n"
        target = self._stream if self._stream is not None else sys.stdout
        try:
            with self._lock:
                target.write(line)
                target.flush()
        except OSError as exc:
            raise DeliveryError(str(exc)) from None


class WebhookChannel(Channel):
    """POST the JSON alert to an https:// webhook, optionally HMAC-SHA256 signed."""

    def __init__(self, cfg: NotifyCfg, poster: HttpPoster | None = None,
                 clock_fn: Callable[[], float] = time.time):
        super().__init__(cfg)
        self._poster = poster or _default_http_post
        self._clock_fn = clock_fn

    def send(self, alert: dict[str, Any]) -> None:
        if not self.cfg.url.lower().startswith("https://"):
            raise DeliveryError(f"webhook URL must use https:// (got {self.cfg.url[:64]!r})")
        body = json.dumps(alert, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"adf-sentinel/{__version__}",
            "X-ADFS-Timestamp": str(int(self._clock_fn())),
        }
        if self.cfg.secret:
            headers["X-ADFS-Signature"] = sign_payload(self.cfg.secret, body)
        self._poster(self.cfg.url, body, headers, self.cfg.timeout_s)


class SlackChannel(Channel):
    """POST a one-line escaped text summary to a Slack incoming webhook."""

    def __init__(self, cfg: NotifyCfg, poster: HttpPoster | None = None):
        super().__init__(cfg)
        self._poster = poster or _default_http_post

    def send(self, alert: dict[str, Any]) -> None:
        if not self.cfg.url.lower().startswith("https://"):
            raise DeliveryError(f"slack URL must use https:// (got {self.cfg.url[:64]!r})")
        body = json.dumps({"text": format_slack_text(alert)}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"adf-sentinel/{__version__}",
        }
        self._poster(self.cfg.url, body, headers, self.cfg.timeout_s)


def build_channels(configs: list[NotifyCfg], *, poster: HttpPoster | None = None,
                   stdout_stream: TextIO | None = None) -> list[Channel]:
    """Instantiate configured channels."""
    out: list[Channel] = []
    for cfg in configs:
        if cfg.type == "file":
            out.append(FileChannel(cfg))
        elif cfg.type == "stdout":
            out.append(StdoutChannel(cfg, stream=stdout_stream))
        elif cfg.type == "webhook":
            out.append(WebhookChannel(cfg, poster=poster))
        elif cfg.type == "slack":
            out.append(SlackChannel(cfg, poster=poster))
    return out


class Outbox:
    """Bounded async delivery queue with worker threads, retries and audit logging."""

    def __init__(self, channels: list[Channel], decision_log: DecisionLog | None = None, *,
                 max_queue: int = 1000, workers: int = 2,
                 sleep_fn: Callable[[float], None] = time.sleep):
        self.channels = list(channels)
        self.decision_log = decision_log
        self._sleep = sleep_fn
        self._queue: queue.Queue[tuple[Channel, dict[str, Any]] | None] = queue.Queue(maxsize=max_queue)
        self._lock = threading.Lock()
        self._closed = False
        self.delivered = 0
        self.failed = 0
        self.skipped = 0
        self.dropped = 0
        self._workers: list[threading.Thread] = []
        n_workers = max(1, int(workers))
        for i in range(n_workers):
            t = threading.Thread(target=self._worker, name=f"adfs-outbox-{i}", daemon=True)
            t.start()
            self._workers.append(t)

    def _log(self, rec: dict[str, Any]) -> None:
        if self.decision_log is not None:
            self.decision_log.write(rec)

    def _deliver_with_retry(self, ch: Channel, alert: dict[str, Any]) -> tuple[bool, int, str]:
        max_attempts = 1 + max(0, int(ch.cfg.retries))
        backoff = max(0.0, float(ch.cfg.backoff_s))
        last_err = ""
        for attempt in range(1, max_attempts + 1):
            try:
                ch.send(alert)
                return True, attempt, ""
            except Exception as exc:  # noqa: BLE001 - channels must never kill worker threads
                last_err = str(exc) or type(exc).__name__
                if attempt < max_attempts:
                    delay = backoff * (2 ** (attempt - 1))
                    if delay > 0:
                        self._sleep(delay)
        return False, max_attempts, last_err

    def _handle(self, ch: Channel, alert: dict[str, Any]) -> None:
        ok, attempts, err = self._deliver_with_retry(ch, alert)
        base = {
            "channel": ch.name, "channel_type": ch.type,
            "alert_id": alert.get("id", ""), "category": alert.get("category", ""),
            "severity": alert.get("severity", ""), "attempts": attempts,
        }
        if ok:
            with self._lock:
                self.delivered += 1
            self._log({"kind": "delivery", "status": "delivered", **base})
        else:
            with self._lock:
                self.failed += 1
            self._log({"kind": "delivery-failed", "status": "failed", "error": err, **base})

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                ch, alert = item
                self._handle(ch, alert)
            finally:
                self._queue.task_done()

    def submit(self, alert: dict[str, Any]) -> int:
        """Non-blocking enqueue of *alert* for every matching channel; returns enqueued count."""
        if self._closed:
            return 0
        outbound = bool(alert.get("policy", {}).get("outbound", True))
        queued = 0
        for ch in self.channels:
            if not ch.matches(alert):
                continue
            if not outbound and not ch.local:
                with self._lock:
                    self.skipped += 1
                self._log({
                    "kind": "delivery-skipped", "status": "skipped", "reason": "kill switch active",
                    "channel": ch.name, "channel_type": ch.type,
                    "alert_id": alert.get("id", ""), "category": alert.get("category", ""),
                    "severity": alert.get("severity", ""),
                })
                continue
            try:
                self._queue.put_nowait((ch, alert))
                queued += 1
            except queue.Full:
                with self._lock:
                    self.dropped += 1
                    self.failed += 1
                self._log({
                    "kind": "delivery-failed", "status": "failed", "error": "outbox queue full",
                    "channel": ch.name, "channel_type": ch.type,
                    "alert_id": alert.get("id", ""), "category": alert.get("category", ""),
                    "severity": alert.get("severity", ""), "attempts": 0,
                })
        return queued

    def send_sync(self, alert: dict[str, Any], channel_name: str | None = None, *,
                  bypass_filters: bool = False) -> list[dict[str, Any]]:
        """Deliver synchronously (used by ``test-notify``); returns per-channel status dicts."""
        outbound = bool(alert.get("policy", {}).get("outbound", True))
        targets = [c for c in self.channels if c.name == channel_name] if channel_name else [
            c for c in self.channels if c.enabled]
        results: list[dict[str, Any]] = []
        for ch in targets:
            if not bypass_filters and not ch.matches(alert):
                continue
            if not outbound and not ch.local:
                with self._lock:
                    self.skipped += 1
                self._log({
                    "kind": "delivery-skipped", "status": "skipped", "reason": "kill switch active",
                    "channel": ch.name, "channel_type": ch.type, "alert_id": alert.get("id", ""),
                })
                results.append({"channel": ch.name, "type": ch.type, "ok": True,
                                "skipped": True, "reason": "kill switch active", "attempts": 0})
                continue
            ok, attempts, err = self._deliver_with_retry(ch, alert)
            if ok:
                with self._lock:
                    self.delivered += 1
                self._log({"kind": "delivery", "status": "delivered", "channel": ch.name,
                           "channel_type": ch.type, "alert_id": alert.get("id", ""),
                           "attempts": attempts})
                results.append({"channel": ch.name, "type": ch.type, "ok": True,
                                "skipped": False, "attempts": attempts})
            else:
                with self._lock:
                    self.failed += 1
                self._log({"kind": "delivery-failed", "status": "failed", "channel": ch.name,
                           "channel_type": ch.type, "alert_id": alert.get("id", ""),
                           "attempts": attempts, "error": err})
                results.append({"channel": ch.name, "type": ch.type, "ok": False,
                                "skipped": False, "attempts": attempts, "error": err})
        return results

    def flush(self, timeout_s: float = 30.0) -> bool:
        """Block until every currently queued item has been processed (or *timeout_s* passes)."""
        deadline = time.monotonic() + timeout_s
        while self._queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        return self._queue.unfinished_tasks == 0

    def close(self, timeout_s: float = 30.0) -> None:
        if self._closed:
            return
        self._closed = True
        self.flush(timeout_s=timeout_s)
        for _ in self._workers:
            try:
                self._queue.put(None, timeout=1.0)
            except queue.Full:
                break
        for t in self._workers:
            t.join(timeout=max(0.5, timeout_s / max(1, len(self._workers))))

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "delivered": self.delivered,
                "failed": self.failed,
                "skipped": self.skipped,
                "dropped": self.dropped,
                "queued": self._queue.qsize(),
            }

    def __enter__(self) -> "Outbox":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
