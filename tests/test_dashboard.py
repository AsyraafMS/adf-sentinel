"""Unit and end-to-end HTTP tests for the ADF Sentinel trends dashboard."""

from __future__ import annotations

import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from typing import Any

from adf_sentinel import ALERT_SCHEMA
from adf_sentinel.cli import build_parser, main as cli_main
from adf_sentinel.config import default_config
from adf_sentinel.dashboard.server import (
    CSP_HEADER,
    MAX_TIMESERIES_POINTS,
    BadRequestError,
    build_alerts,
    build_campaigns,
    build_summary,
    build_timeseries,
    build_top,
    collect_alert_paths,
    create_server,
    format_url,
    is_loopback_host,
    load_alert_file,
    parse_range,
)
from adf_sentinel.model import iso, parse_ts


def _make_alert(
    created_utc: str,
    *,
    severity: str = "medium",
    category: str = "recon",
    title: str = "Test alert",
    source: str = "203.0.113.10",
    asset: str = "demo-app",
    alert_id: str = "0123456789abcdef",
    alert_type: str = "new",
    features: dict[str, Any] | None = None,
    suppressed_before: int = 0,
    schema: str | None = ALERT_SCHEMA,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "id": alert_id,
        "type": alert_type,
        "created_utc": created_utc,
        "severity": severity,
        "category": category,
        "title": title,
        "asset": {"name": asset, "ip": "127.0.0.1", "ports": [8080]},
        "source": {"ip": source, "entity": source},
        "features": features if features is not None else {},
        "suppressed_before": suppressed_before,
    }
    if schema is not None:
        doc["schema"] = schema
    return doc


def _write_jsonl(path: str, items: list[Any]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for item in items:
            if isinstance(item, str):
                fh.write(item + "\n")
            else:
                fh.write(json.dumps(item) + "\n")


class TestDashboardAggregation(unittest.TestCase):
    def test_host_helpers_and_collect_paths(self) -> None:
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("127.0.1.1"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("::"))
        self.assertFalse(is_loopback_host("192.0.2.5"))
        self.assertFalse(is_loopback_host(""))

        self.assertEqual(format_url("127.0.0.1", 8787), "http://127.0.0.1:8787/")
        self.assertEqual(format_url("::1", 9000), "http://[::1]:9000/")

        with tempfile.TemporaryDirectory() as td:
            a1 = os.path.join(td, "a1.jsonl")
            a2 = os.path.join(td, "a2.jsonl")
            disabled = os.path.join(td, "disabled.jsonl")
            cfg = default_config(
                base_dir=td,
                notify=[
                    {"name": "f1", "type": "file", "enabled": True, "path": a1},
                    {"name": "f-off", "type": "file", "enabled": False, "path": disabled},
                    {"name": "out", "type": "stdout", "enabled": True},
                ],
            )
            paths = collect_alert_paths(cfg, extra_alerts=[a1, a2])
            self.assertEqual([os.path.abspath(p) for p in paths], [os.path.abspath(a1), os.path.abspath(a2)])

    def test_parse_range_iso_epoch_and_errors(self) -> None:
        s, u = parse_range("", "")
        self.assertIsNone(s)
        self.assertIsNone(u)

        s, u = parse_range("2026-12-15T10:00:00Z", "2026-12-15T12:00:00Z")
        self.assertEqual(iso(s), "2026-12-15T10:00:00Z")
        self.assertEqual(iso(u), "2026-12-15T12:00:00Z")

        ep_s = str(int(parse_ts("2026-12-15T10:00:00Z")))
        s2, u2 = parse_range(ep_s, None)
        self.assertEqual(s2, s)
        self.assertIsNone(u2)

        with self.assertRaises(BadRequestError):
            parse_range("not-a-timestamp", None)
        with self.assertRaises(BadRequestError):
            parse_range("inf", None)
        with self.assertRaises(BadRequestError):
            parse_range("2026-12-15T12:00:00Z", "2026-12-15T10:00:00Z")

    def test_tolerates_missing_empty_malformed_unknown_version_and_tail_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "does-not-exist.jsonl")
            empty = os.path.join(td, "empty.jsonl")
            mixed = os.path.join(td, "mixed.jsonl")
            open(empty, "w", encoding="utf-8").close()

            _write_jsonl(mixed, [
                "",
                "{not json at all",
                "[1, 2, 3]",
                _make_alert("2026-12-15T10:00:00Z", schema="adfs.alert/v2"),
                {"schema": ALERT_SCHEMA, "category": "recon", "severity": "medium", "created_utc": "bad-ts"},
                {"unrelated": True},
                _make_alert("2026-12-15T10:01:00Z", alert_id="good1"),
                _make_alert("2026-12-15T10:02:00Z", alert_id="good2"),
            ])

            recs, bad = load_alert_file(mixed)
            self.assertEqual(len(recs), 2)
            self.assertEqual(bad, 5)

            # Tail cap reads only the last max_lines lines of the file.
            recs_tail, _ = load_alert_file(mixed, max_lines=1)
            self.assertEqual(len(recs_tail), 1)
            self.assertEqual(recs_tail[0][1]["id"], "good2")

            summary = build_summary([missing, empty, mixed], decisions_path=os.path.join(td, "no-dec.jsonl"),
                                    status_path=os.path.join(td, "no-status.json"))
            self.assertEqual(summary["totals"]["alerts"], 2)
            self.assertEqual(summary["status"], {})
            self.assertEqual(len(summary["files"]), 3)
            self.assertEqual(summary["files"][0]["alerts"], 0)
            self.assertEqual(summary["files"][0]["bad_lines"], 0)
            self.assertEqual(summary["files"][2]["alerts"], 2)
            self.assertEqual(summary["files"][2]["bad_lines"], 5)

    def test_timeseries_bucketing_zerofill_and_500_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "alerts.jsonl")
            _write_jsonl(p, [
                _make_alert("2026-12-15T10:05:00Z", severity="high", category="campaign"),
                _make_alert("2026-12-15T10:45:00Z", severity="medium", category="recon"),
                _make_alert("2026-12-15T13:15:00Z", severity="critical", category="exploit-success"),
            ])

            ts_h = build_timeseries([p], bucket="hour")
            self.assertEqual(ts_h["bucket"], "hour")
            self.assertEqual([pt["t"] for pt in ts_h["points"]], [
                "2026-12-15T10:00:00Z",
                "2026-12-15T11:00:00Z",
                "2026-12-15T12:00:00Z",
                "2026-12-15T13:00:00Z",
            ])
            self.assertEqual([pt["total"] for pt in ts_h["points"]], [2, 0, 0, 1])
            self.assertEqual(ts_h["points"][0]["by_severity"], {"high": 1, "medium": 1})
            self.assertEqual(ts_h["points"][1]["by_severity"], {})
            self.assertEqual(ts_h["points"][3]["by_category"], {"exploit-success": 1})

            # Range > 500 hours auto-switches bucket from hour to day.
            p_long = os.path.join(td, "long.jsonl")
            _write_jsonl(p_long, [
                _make_alert("2026-11-01T00:10:00Z"),
                _make_alert("2026-12-15T23:50:00Z"),
            ])
            ts_auto = build_timeseries([p_long], bucket="hour")
            self.assertEqual(ts_auto["bucket"], "day")
            self.assertEqual(len(ts_auto["points"]), 45)
            self.assertEqual(ts_auto["points"][0]["total"], 1)
            self.assertEqual(ts_auto["points"][-1]["total"], 1)

            # Range > 500 days truncates to last 500 daily buckets.
            p_huge = os.path.join(td, "huge.jsonl")
            _write_jsonl(p_huge, [
                _make_alert("2023-01-01T00:00:00Z"),
                _make_alert("2026-12-15T12:00:00Z"),
            ])
            ts_cap = build_timeseries([p_huge], bucket="day")
            self.assertEqual(ts_cap["bucket"], "day")
            self.assertEqual(len(ts_cap["points"]), MAX_TIMESERIES_POINTS)
            self.assertEqual(ts_cap["points"][-1]["t"], "2026-12-15T00:00:00Z")
            self.assertEqual(ts_cap["points"][-1]["total"], 1)

            # Empty window returns empty points.
            since_ts, until_ts = parse_range("2027-01-01T00:00:00Z", "2027-01-02T00:00:00Z")
            self.assertEqual(build_timeseries([p], bucket="hour", since_ts=since_ts, until_ts=until_ts),
                             {"bucket": "hour", "points": []})

            with self.assertRaises(BadRequestError):
                build_timeseries([p], bucket="minute")

    def test_top_campaigns_alerts_filters_and_suppressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            alerts_p = os.path.join(td, "alerts.jsonl")
            dec_p = os.path.join(td, "decisions.jsonl")
            _write_jsonl(alerts_p, [
                _make_alert(
                    "2026-12-15T10:00:00Z", severity="low", category="tool-fingerprint",
                    source="198.51.100.1", asset="api", alert_id="a1",
                    title="Tool detected\x00 token=SuperSecret123", suppressed_before=3,
                ),
                _make_alert(
                    "2026-12-15T10:05:00Z", severity="high", category="campaign",
                    source="198.51.100.1", asset="web", alert_id="a2",
                    title="Campaign 1",
                    features={
                        "confidence": 0.78, "episodes": 4, "attack_episodes": 3,
                        "tools": ["curl", "ffuf"], "stages": ["enum", "auth"],
                        "adaptation": 0.33, "variant": "multi-tool",
                    },
                ),
                _make_alert(
                    "2026-12-15T10:10:00Z", severity="critical", category="campaign",
                    source="198.51.100.2", asset="web", alert_id="a3",
                    title="Campaign 2 minimal features",
                    features={"confidence": 0.91},
                ),
                _make_alert(
                    "2026-12-15T10:15:00Z", severity="high", category="sensor-health",
                    source="", asset="sensor", alert_id="a4", title="Sensor silent",
                ),
            ])
            _write_jsonl(dec_p, [
                "bad decision line",
                {"kind": "decision", "decision": "suppress", "reason": "duplicate within dedupe window",
                 "event_utc": "2026-12-15T10:01:00Z"},
                {"kind": "decision", "decision": "suppress", "reason": "below min_severity",
                 "event_utc": "2026-12-15T10:02:00Z"},
                {"kind": "decision", "decision": "notify", "reason": "new finding",
                 "event_utc": "2026-12-15T10:05:00Z"},
                {"kind": "delivery", "status": "delivered", "logged_utc": "2026-12-15T10:05:01Z"},
                {"kind": "decision", "decision": "suppress", "reason": "hourly rate cap",
                 "event_utc": "2026-12-15T12:00:00Z"},
            ])

            # Decisions present -> counts decisions within range.
            since_ts, until_ts = parse_range("2026-12-15T10:00:00Z", "2026-12-15T11:00:00Z")
            s_with_dec = build_summary([alerts_p], dec_p, None, since_ts=since_ts, until_ts=until_ts)
            self.assertEqual(s_with_dec["totals"]["alerts"], 4)
            self.assertEqual(s_with_dec["totals"]["suppressed"], 2)
            self.assertEqual(s_with_dec["totals"]["suppressed_reasons"], {
                "duplicate within dedupe window": 1,
                "below min_severity": 1,
            })
            self.assertEqual(s_with_dec["totals"]["active_sources"], 2)  # excludes empty source
            self.assertEqual(s_with_dec["totals"]["last_alert_utc"], "2026-12-15T10:15:00Z")

            # Without decisions.jsonl -> falls back to suppressed_before.
            s_no_dec = build_summary([alerts_p], os.path.join(td, "missing.jsonl"), None)
            self.assertEqual(s_no_dec["totals"]["suppressed"], 3)

            # Top dimensions.
            self.assertEqual(build_top([alerts_p], dim="source", limit=10), [
                {"name": "198.51.100.1", "count": 2},
                {"name": "198.51.100.2", "count": 1},
            ])
            self.assertEqual(build_top([alerts_p], dim="asset", limit=2), [
                {"name": "web", "count": 2},
                {"name": "api", "count": 1},
            ])
            self.assertEqual(build_top([alerts_p], dim="category", limit=1), [
                {"name": "campaign", "count": 2},
            ])
            with self.assertRaises(BadRequestError):
                build_top([alerts_p], dim="nope")

            # Campaigns: chronological order, missing features -> None.
            camps = build_campaigns([alerts_p])
            self.assertEqual(len(camps), 2)
            self.assertEqual(camps[0]["confidence"], 0.78)
            self.assertEqual(camps[0]["episodes"], 4)
            self.assertEqual(camps[0]["attack_episodes"], 3)
            self.assertEqual(camps[0]["tools"], ["curl", "ffuf"])
            self.assertEqual(camps[0]["stages"], ["enum", "auth"])
            self.assertEqual(camps[0]["adaptation"], 0.33)
            self.assertEqual(camps[0]["variant"], "multi-tool")
            self.assertEqual(camps[1]["confidence"], 0.91)
            self.assertIsNone(camps[1]["episodes"])
            self.assertIsNone(camps[1]["tools"])
            self.assertIsNone(camps[1]["variant"])

            # Alerts: newest first, filters, redaction & sanitisation.
            all_a = build_alerts([alerts_p], limit=50)
            self.assertEqual([a["id"] for a in all_a], ["a4", "a3", "a2", "a1"])
            self.assertEqual(set(all_a[0].keys()),
                             {"created_utc", "severity", "category", "title", "source", "asset", "id"})
            self.assertNotIn("SuperSecret123", all_a[-1]["title"])
            self.assertNotIn("\x00", all_a[-1]["title"])

            only_camp_high = build_alerts([alerts_p], category="campaign", severity="HIGH")
            self.assertEqual([a["id"] for a in only_camp_high], ["a2"])


class TestDashboardHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        td = self._td.name
        self.alerts_path = os.path.join(td, "alerts.jsonl")
        self.decisions_path = os.path.join(td, "decisions.jsonl")
        self.status_path = os.path.join(td, "status.json")

        _write_jsonl(self.alerts_path, [
            "corrupt json line",
            _make_alert("2026-12-15T09:00:00Z", schema="adfs.alert/v99", alert_id="badver"),
            _make_alert(
                "2026-12-15T10:15:00Z", severity="medium", category="recon",
                title="<script>alert(1)</script> recon sweep", source="203.0.113.5",
                asset="shop", alert_id="id1",
            ),
            _make_alert(
                "2026-12-15T12:30:00Z", severity="high", category="campaign",
                title="Multi-tool agent campaign", source="203.0.113.5",
                asset="shop", alert_id="id2",
                features={
                    "confidence": 0.82, "episodes": 5, "attack_episodes": 4,
                    "tools": ["ffuf", "sqlmap"], "stages": ["enum", "probe:sqli"],
                    "adaptation": 0.67, "variant": "multi-tool",
                },
            ),
            _make_alert(
                "2026-12-15T12:45:00Z", severity="critical", category="exploit-success",
                title="RCE confirmed", source="198.51.100.99",
                asset="admin", alert_id="id3",
            ),
        ])
        _write_jsonl(self.decisions_path, [
            {"kind": "decision", "decision": "suppress", "reason": "duplicate within dedupe window",
             "event_utc": "2026-12-15T10:16:00Z"},
            {"kind": "decision", "decision": "suppress", "reason": "hourly rate cap",
             "event_utc": "2026-12-15T12:46:00Z"},
        ])
        with open(self.status_path, "w", encoding="utf-8") as fh:
            json.dump({
                "updated_utc": "2026-12-15T12:50:00Z",
                "events": 1234,
                "malformed": 2,
                "findings": 10,
                "notify": 3,
                "suppress": 2,
                "kill_switch": False,
            }, fh)

        self.server = create_server(
            "127.0.0.1", 0, [self.alerts_path],
            decisions_path=self.decisions_path,
            status_path=self.status_path,
        )
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3.0)
        self._td.cleanup()

    def _request(self, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, body
        finally:
            conn.close()

    def test_html_and_static_js_headers_and_csp(self) -> None:
        status, headers, body = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/html"))
        self.assertEqual(headers["content-security-policy"], CSP_HEADER)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        html_text = body.decode("utf-8")
        self.assertIn("ADF Sentinel", html_text)
        self.assertIn('<script src="/static/app.js"', html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)

        status, headers, js_body = self._request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/javascript"))
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        js_text = js_body.decode("utf-8")
        self.assertIn("/api/summary", js_text)
        self.assertNotIn("innerHTML", js_text)

        # Static path traversal / unknown static file -> 404.
        status, _, body = self._request("GET", "/static/../server.py")
        self.assertEqual(status, 404)
        self.assertIn("error", json.loads(body))

    def test_api_endpoints_and_live_file_reload(self) -> None:
        # /api/summary
        status, headers, body = self._request("GET", "/api/summary")
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        summary = json.loads(body)
        self.assertEqual(summary["totals"]["alerts"], 3)
        self.assertEqual(summary["totals"]["suppressed"], 2)
        self.assertEqual(summary["totals"]["active_sources"], 2)
        self.assertEqual(summary["totals"]["by_severity"], {"medium": 1, "high": 1, "critical": 1})
        self.assertEqual(summary["totals"]["by_category"], {"recon": 1, "campaign": 1, "exploit-success": 1})
        self.assertEqual(summary["status"]["events"], 1234)
        self.assertEqual(summary["files"][0]["alerts"], 3)
        self.assertEqual(summary["files"][0]["bad_lines"], 2)

        # /api/timeseries (zero-filled hourly)
        status, _, body = self._request("GET", "/api/timeseries?bucket=hour")
        self.assertEqual(status, 200)
        ts = json.loads(body)
        self.assertEqual(ts["bucket"], "hour")
        self.assertEqual([p["t"] for p in ts["points"]], [
            "2026-12-15T10:00:00Z",
            "2026-12-15T11:00:00Z",
            "2026-12-15T12:00:00Z",
        ])
        self.assertEqual([p["total"] for p in ts["points"]], [1, 0, 2])

        # /api/top
        status, _, body = self._request("GET", "/api/top?dim=source&limit=10")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), [
            {"name": "203.0.113.5", "count": 2},
            {"name": "198.51.100.99", "count": 1},
        ])
        status, _, body = self._request("GET", "/api/top?dim=asset&limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), [{"name": "shop", "count": 2}])

        # /api/campaigns
        status, _, body = self._request("GET", "/api/campaigns")
        self.assertEqual(status, 200)
        camps = json.loads(body)
        self.assertEqual(len(camps), 1)
        c = camps[0]
        self.assertEqual(c["confidence"], 0.82)
        self.assertEqual(c["episodes"], 5)
        self.assertEqual(c["attack_episodes"], 4)
        self.assertEqual(c["tools"], ["ffuf", "sqlmap"])
        self.assertEqual(c["stages"], ["enum", "probe:sqli"])
        self.assertEqual(c["adaptation"], 0.67)
        self.assertEqual(c["variant"], "multi-tool")

        # /api/alerts with filters & newest-first order
        status, _, body = self._request("GET", "/api/alerts?limit=50")
        self.assertEqual(status, 200)
        alerts = json.loads(body)
        self.assertEqual([a["id"] for a in alerts], ["id3", "id2", "id1"])

        status, _, body = self._request("GET", "/api/alerts?category=campaign&severity=high")
        self.assertEqual(status, 200)
        self.assertEqual([a["id"] for a in json.loads(body)], ["id2"])

        # Range query using epoch seconds
        since_ep = int(parse_ts("2026-12-15T12:00:00Z"))
        status, _, body = self._request("GET", f"/api/summary?since={since_ep}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["totals"]["alerts"], 2)

        # Live reload: append a new alert and verify immediately visible without restart.
        with open(self.alerts_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(_make_alert("2026-12-15T13:00:00Z", alert_id="id4")) + "\n")
        status, _, body = self._request("GET", "/api/summary")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["totals"]["alerts"], 4)

    def test_errors_404_400_405(self) -> None:
        # 404 unknown route
        status, _, body = self._request("GET", "/api/nope")
        self.assertEqual(status, 404)
        self.assertIn("error", json.loads(body))

        # 400 bad range / bad params
        for bad_url in (
            "/api/summary?since=not-a-date",
            "/api/summary?since=2026-12-16T00:00:00Z&until=2026-12-15T00:00:00Z",
            "/api/timeseries?bucket=second",
            "/api/top?dim=invalid",
            "/api/alerts?limit=0",
            "/api/alerts?limit=abc",
        ):
            status, _, body = self._request("GET", bad_url)
            self.assertEqual(status, 400, f"expected 400 for {bad_url}")
            err = json.loads(body)
            self.assertIn("error", err)
            self.assertNotIn("Traceback", err["error"])

        # 405 read-only enforcement
        status, headers, body = self._request("POST", "/api/summary")
        self.assertEqual(status, 405)
        self.assertEqual(headers["allow"], "GET, HEAD")
        self.assertIn("error", json.loads(body))


class TestDashboardCLI(unittest.TestCase):
    def test_cli_arg_parsing_and_invalid_port(self) -> None:
        parser = build_parser()
        args = parser.parse_args([
            "dashboard", "-c", "examples/adf-sentinel.toml",
            "--host", "127.0.0.1", "--port", "0",
            "--alerts", "a.jsonl", "--alerts", "b.jsonl",
        ])
        self.assertEqual(args.command, "dashboard")
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 0)
        self.assertEqual(args.alerts, ["a.jsonl", "b.jsonl"])

        err = io.StringIO()
        import contextlib
        with contextlib.redirect_stderr(err):
            rc = cli_main(["dashboard", "-c", "examples/adf-sentinel.toml", "--port", "70000"])
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(err.getvalue())["ok"])

    def test_run_server_prints_url_and_warns_non_loopback(self) -> None:
        from unittest import mock
        from adf_sentinel.dashboard.server import run_server

        with tempfile.TemporaryDirectory() as td:
            cfg = default_config(base_dir=td)
            out, err = io.StringIO(), io.StringIO()

            # Loopback: no warning, prints bound ephemeral port URL, exits cleanly on KeyboardInterrupt.
            with mock.patch("adf_sentinel.dashboard.server.DashboardServer.serve_forever", side_effect=KeyboardInterrupt):
                rc = run_server(cfg, host="127.0.0.1", port=0, out=out, err=err)
            self.assertEqual(rc, 0)
            self.assertEqual(err.getvalue(), "")
            self.assertIn("http://127.0.0.1:", out.getvalue())
            self.assertNotIn(":0/", out.getvalue())

            # Non-loopback: warns on stderr.
            out2, err2 = io.StringIO(), io.StringIO()
            fake_srv = mock.MagicMock()
            fake_srv.server_address = ("0.0.0.0", 9876)
            fake_srv.serve_forever.side_effect = KeyboardInterrupt
            with mock.patch("adf_sentinel.dashboard.server.create_server", return_value=fake_srv):
                rc2 = run_server(cfg, host="0.0.0.0", port=0, out=out2, err=err2)
            self.assertEqual(rc2, 0)
            self.assertIn("WARNING", err2.getvalue())
            self.assertIn("http://0.0.0.0:9876/", out2.getvalue())


if __name__ == "__main__":
    unittest.main()
