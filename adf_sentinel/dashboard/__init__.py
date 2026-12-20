"""Read-only, stdlib-only trends dashboard for ADF Sentinel outputs."""

from __future__ import annotations

from adf_sentinel.dashboard.server import (
    CSP_HEADER,
    MAX_LINES_PER_FILE,
    MAX_TIMESERIES_POINTS,
    BadRequestError,
    DashboardServer,
    build_alerts,
    build_campaigns,
    build_summary,
    build_timeseries,
    build_top,
    collect_alert_paths,
    create_server,
    format_url,
    is_loopback_host,
    run_server,
)

__all__ = [
    "CSP_HEADER",
    "MAX_LINES_PER_FILE",
    "MAX_TIMESERIES_POINTS",
    "BadRequestError",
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
    "run_server",
]
