"""Read-only stdlib HTTP server for the ADF Sentinel trends dashboard."""

from __future__ import annotations

import ipaddress
import json
import os
import signal
import socket
import sys
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Sequence, TextIO

from adf_sentinel.config import Config
from adf_sentinel.dashboard.data import (
    MAX_LINES_PER_FILE,
    MAX_TIMESERIES_POINTS,
    BadRequestError,
    build_alerts,
    build_campaigns,
    build_summary,
    build_timeseries,
    build_top,
    collect_alert_paths,
    load_alert_file,
    load_alerts,
    load_decisions,
    load_status,
    parse_limit,
    parse_query_ts,
    parse_range,
)
from adf_sentinel.dashboard.page import render_page
from adf_sentinel.model import sanitise

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_STATIC_APP_JS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "app.js")


def is_loopback_host(host: str) -> bool:
    """Return True if *host* refers exclusively to a loopback interface."""
    h = (host or "").strip()
    if not h:
        return False
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def format_url(host: str, port: int) -> str:
    """Format an HTTP URL for *host* and *port* (bracketing IPv6 literals)."""
    h = (host or "").strip() or "0.0.0.0"
    if ":" in h and not h.startswith("["):
        return f"http://[{h}]:{port}/"
    return f"http://{h}:{port}/"


class DashboardServer(ThreadingHTTPServer):
    """Threaded stdlib HTTP server carrying read-only dashboard data paths."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        alert_paths: Sequence[str],
        *,
        decisions_path: str | None = None,
        status_path: str | None = None,
        max_lines: int = MAX_LINES_PER_FILE,
    ):
        self.alert_paths: tuple[str, ...] = tuple(alert_paths)
        self.decisions_path: str | None = decisions_path
        self.status_path: str | None = status_path
        self.max_lines: int = max_lines
        super().__init__(server_address, DashboardHandler)


class _DashboardServerV6(DashboardServer):
    address_family = socket.AF_INET6


def _qparam(qs: dict[str, list[str]], key: str) -> str | None:
    vals = qs.get(key)
    return vals[-1] if vals else None


class DashboardHandler(BaseHTTPRequestHandler):
    """Read-only HTTP request handler for the ADF Sentinel trends dashboard."""

    server_version = "adf-sentinel"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    server: DashboardServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.close_connection = True
            if not head_only:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _send_json(self, status: int, payload: Any, *, head_only: bool = False) -> None:
        body = (json.dumps(payload, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", head_only=head_only)

    def _handle_read(self, *, head_only: bool) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        route = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        srv = self.server

        try:
            if route == "/":
                body = render_page().encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    body,
                    "text/html; charset=utf-8",
                    extra_headers={"Content-Security-Policy": CSP_HEADER},
                    head_only=head_only,
                )
                return

            if route == "/static/app.js":
                try:
                    with open(_STATIC_APP_JS, "rb") as fh:
                        body = fh.read()
                except OSError:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"error": "static asset unavailable"},
                        head_only=head_only,
                    )
                    return
                self._send_bytes(HTTPStatus.OK, body, "text/javascript; charset=utf-8", head_only=head_only)
                return

            if route == "/api/summary":
                since_ts, until_ts = parse_range(_qparam(qs, "since"), _qparam(qs, "until"))
                data = build_summary(
                    srv.alert_paths,
                    srv.decisions_path,
                    srv.status_path,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    max_lines=srv.max_lines,
                )
                self._send_json(HTTPStatus.OK, data, head_only=head_only)
                return

            if route == "/api/timeseries":
                since_ts, until_ts = parse_range(_qparam(qs, "since"), _qparam(qs, "until"))
                bucket = (_qparam(qs, "bucket") or "hour").strip().lower()
                data = build_timeseries(
                    srv.alert_paths,
                    bucket=bucket,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    max_lines=srv.max_lines,
                )
                self._send_json(HTTPStatus.OK, data, head_only=head_only)
                return

            if route == "/api/top":
                since_ts, until_ts = parse_range(_qparam(qs, "since"), _qparam(qs, "until"))
                dim = (_qparam(qs, "dim") or "source").strip().lower()
                limit = parse_limit(_qparam(qs, "limit"), 10)
                data = build_top(
                    srv.alert_paths,
                    dim=dim,
                    limit=limit,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    max_lines=srv.max_lines,
                )
                self._send_json(HTTPStatus.OK, data, head_only=head_only)
                return

            if route == "/api/campaigns":
                since_ts, until_ts = parse_range(_qparam(qs, "since"), _qparam(qs, "until"))
                data = build_campaigns(
                    srv.alert_paths,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    max_lines=srv.max_lines,
                )
                self._send_json(HTTPStatus.OK, data, head_only=head_only)
                return

            if route == "/api/alerts":
                since_ts, until_ts = parse_range(_qparam(qs, "since"), _qparam(qs, "until"))
                limit = parse_limit(_qparam(qs, "limit"), 50)
                data = build_alerts(
                    srv.alert_paths,
                    limit=limit,
                    since_ts=since_ts,
                    until_ts=until_ts,
                    category=_qparam(qs, "category"),
                    severity=_qparam(qs, "severity"),
                    max_lines=srv.max_lines,
                )
                self._send_json(HTTPStatus.OK, data, head_only=head_only)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"}, head_only=head_only)
        except BadRequestError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)}, head_only=head_only)
        except Exception:  # noqa: BLE001 - never leak stack traces over HTTP
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"}, head_only=head_only)

    def do_GET(self) -> None:
        self._handle_read(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_read(head_only=True)

    def _method_not_allowed(self) -> None:
        body = (json.dumps({"error": "method not allowed"}, sort_keys=True) + "\n").encode("utf-8")
        self._send_bytes(
            HTTPStatus.METHOD_NOT_ALLOWED,
            body,
            "application/json; charset=utf-8",
            extra_headers={"Allow": "GET, HEAD"},
        )

    def do_POST(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        msg = sanitise(message or HTTPStatus(code).phrase, 200) if code in HTTPStatus._value2member_map_ else "error"
        self._send_json(code, {"error": msg})


def create_server(
    host: str,
    port: int,
    alert_paths: Sequence[str],
    *,
    decisions_path: str | None = None,
    status_path: str | None = None,
    max_lines: int = MAX_LINES_PER_FILE,
) -> DashboardServer:
    """Instantiate and bind a :class:`DashboardServer` (supports IPv4, IPv6, and port 0)."""
    cls: type[DashboardServer] = DashboardServer
    try:
        if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
            cls = _DashboardServerV6
    except ValueError:
        pass
    return cls(
        (host, port),
        alert_paths,
        decisions_path=decisions_path,
        status_path=status_path,
        max_lines=max_lines,
    )


def run_server(
    cfg: Config,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    extra_alerts: Sequence[str] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Start the read-only trends dashboard and block until Ctrl-C / SIGTERM."""
    stdout = sys.stdout if out is None else out
    stderr = sys.stderr if err is None else err

    if not is_loopback_host(host):
        stderr.write(
            f"WARNING: binding dashboard to non-loopback address {host!r}; "
            "the server is read-only, but alert and telemetry data is sensitive.\n"
        )
        stderr.flush()

    alert_paths = collect_alert_paths(cfg, extra_alerts)
    decisions_path = os.path.join(cfg.state_dir, "decisions.jsonl")
    status_path = os.path.join(cfg.state_dir, "status.json")

    srv = create_server(
        host,
        port,
        alert_paths,
        decisions_path=decisions_path,
        status_path=status_path,
    )
    bound_host = str(srv.server_address[0])
    bound_port = int(srv.server_address[1])
    display_host = host if host and host.lower() == "localhost" else bound_host
    stdout.write(f"ADF Sentinel dashboard listening on {format_url(display_host, bound_port)}\n")
    stdout.flush()

    installed_signals: list[tuple[int, Any]] = []
    if threading.current_thread() is threading.main_thread():
        def _on_signal(_signum: int, _frame: Any) -> None:
            threading.Thread(target=srv.shutdown, daemon=True).start()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev = signal.getsignal(sig)
                signal.signal(sig, _on_signal)
                installed_signals.append((sig, prev))
            except (OSError, ValueError):
                pass

    try:
        srv.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        for sig, prev in installed_signals:
            try:
                signal.signal(sig, prev)
            except (OSError, ValueError):
                pass
    return 0


__all__ = [
    "CSP_HEADER",
    "MAX_LINES_PER_FILE",
    "MAX_TIMESERIES_POINTS",
    "BadRequestError",
    "DashboardHandler",
    "DashboardServer",
    "build_alerts",
    "build_campaigns",
    "build_summary",
    "build_timeseries",
    "build_top",
    "collect_alert_paths",
    "create_server",
    "format_url",
    "is_loopback_host",
    "load_alert_file",
    "load_alerts",
    "load_decisions",
    "load_status",
    "parse_limit",
    "parse_query_ts",
    "parse_range",
    "run_server",
]
