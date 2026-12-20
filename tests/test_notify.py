"""Tests for notification channels (file, stdout, webhook HMAC, slack) and async Outbox."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request

from adf_sentinel.config import NotifyCfg
from adf_sentinel.notify.channels import (
    DeliveryError,
    FileChannel,
    Outbox,
    SlackChannel,
    StdoutChannel,
    WebhookChannel,
    _NoRedirect,
    format_slack_text,
    sign_payload,
)
from adf_sentinel.policy import DecisionLog


def _sample_alert(sev: str = "high", cat: str = "campaign", outbound: bool = True) -> dict:
    return {
        "schema": "adfs.alert/v1",
        "id": "0123456789abcdef",
        "type": "new",
        "created_utc": "2026-12-15T12:00:00Z",
        "severity": sev,
        "category": cat,
        "title": "Test <script> & alert\nline2",
        "basis": "inferred",
        "asset": {"name": "web&prod", "ip": "10.0.0.10", "ports": [443]},
        "source": {"ip": "198.51.100.9", "entity": "198.51.100.9"},
        "first_utc": "2026-12-15T11:58:00Z",
        "last_utc": "2026-12-15T12:00:00Z",
        "count": 1,
        "detections": [],
        "evidence": [],
        "features": {},
        "recommended": [],
        "policy": {"phase": 1, "decision": "notify", "reason": "new finding", "outbound": outbound},
        "suppressed_before": 0,
    }


class TestChannelsAndOutbox(unittest.TestCase):
    def test_file_and_stdout_channels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "sub", "alerts.jsonl")
            fch = FileChannel(NotifyCfg(name="f", type="file", path=out_path, min_severity="low"))
            buf = io.StringIO()
            sch = StdoutChannel(NotifyCfg(name="s", type="stdout", min_severity="low"), stream=buf)
            alert = _sample_alert()
            fch.send(alert)
            sch.send(alert)

            with open(out_path, "r", encoding="utf-8") as fh:
                loaded_f = json.loads(fh.read().strip())
            loaded_s = json.loads(buf.getvalue().strip())
            self.assertEqual(loaded_f["id"], alert["id"])
            self.assertEqual(loaded_s["id"], alert["id"])

    def test_webhook_hmac_signature_and_headers(self) -> None:
        captured: list[tuple[str, bytes, dict[str, str], float]] = []

        def fake_post(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
            captured.append((url, body, headers, timeout_s))
            return 200

        cfg = NotifyCfg(name="wh", type="webhook", url="https://hooks.example.org/adfs",
                        secret="super-secret", timeout_s=3.0)
        ch = WebhookChannel(cfg, poster=fake_post, clock_fn=lambda: 1700000000.0)
        alert = _sample_alert()
        ch.send(alert)

        self.assertEqual(len(captured), 1)
        url, body, headers, timeout_s = captured[0]
        self.assertEqual(url, "https://hooks.example.org/adfs")
        self.assertEqual(timeout_s, 3.0)
        self.assertEqual(headers["X-ADFS-Timestamp"], "1700000000")
        expected_sig = "sha256=" + hmac.new(b"super-secret", body, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-ADFS-Signature"], expected_sig)
        self.assertEqual(sign_payload("super-secret", body), expected_sig)

    def test_webhook_refuses_http_and_redirects(self) -> None:
        ch = WebhookChannel(NotifyCfg(name="wh", type="webhook", url="http://insecure.example.org/h"))
        with self.assertRaises(DeliveryError):
            ch.send(_sample_alert())

        handler = _NoRedirect()
        req = urllib.request.Request("https://hooks.example.org/h", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.org/")
        self.assertEqual(ctx.exception.code, 302)
        ctx.exception.close()

    def test_slack_channel_escapes_mrkdwn_and_single_line(self) -> None:
        captured: list[bytes] = []

        def fake_post(_url: str, body: bytes, _headers: dict[str, str], _timeout: float) -> int:
            captured.append(body)
            return 200

        ch = SlackChannel(NotifyCfg(name="sl", type="slack", url="https://hooks.slack.com/services/T/B/X"),
                          poster=fake_post)
        alert = _sample_alert()
        ch.send(alert)

        payload = json.loads(captured[0].decode("utf-8"))
        text = payload["text"]
        self.assertNotIn("\n", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("&amp;", text)
        self.assertIn("HIGH", text)
        self.assertIn("198.51.100.9", text)
        self.assertEqual(text, format_slack_text(alert))

    def test_outbox_retries_exponential_backoff_and_logs_delivery_failed(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def failing_post(_url: str, _body: bytes, _headers: dict[str, str], _timeout: float) -> int:
            nonlocal calls
            calls += 1
            raise DeliveryError("boom 503")

        dlog = DecisionLog(None)
        wh = WebhookChannel(
            NotifyCfg(name="wh", type="webhook", url="https://hooks.example.org/a",
                      min_severity="low", retries=3, backoff_s=1.0),
            poster=failing_post,
        )
        with Outbox([wh], dlog, workers=1, sleep_fn=sleeps.append) as ob:
            ob.submit(_sample_alert())
            ob.flush()

        self.assertEqual(calls, 4)  # 1 initial + 3 retries
        self.assertEqual(sleeps, [1.0, 2.0, 4.0])
        self.assertEqual(ob.failed, 1)
        self.assertTrue(any(r.get("kind") == "delivery-failed" and r.get("attempts") == 4 for r in dlog.records))

    def test_kill_switch_delivers_local_and_skips_outbound(self) -> None:
        buf = io.StringIO()
        wh_called = False

        def fake_post(_u: str, _b: bytes, _h: dict[str, str], _t: float) -> int:
            nonlocal wh_called
            wh_called = True
            return 200

        dlog = DecisionLog(None)
        local_ch = StdoutChannel(NotifyCfg(name="out", type="stdout", min_severity="low"), stream=buf)
        remote_ch = WebhookChannel(NotifyCfg(name="wh", type="webhook", url="https://hooks.example.org/h",
                                             min_severity="low"), poster=fake_post)
        with Outbox([local_ch, remote_ch], dlog, workers=1) as ob:
            ob.submit(_sample_alert(outbound=False))
            ob.flush()

        self.assertFalse(wh_called)
        self.assertTrue(buf.getvalue().strip())
        self.assertEqual(ob.delivered, 1)
        self.assertEqual(ob.skipped, 1)
        self.assertTrue(any(r.get("kind") == "delivery-skipped" and r.get("channel") == "wh" for r in dlog.records))

    def test_channel_category_and_severity_filters(self) -> None:
        buf = io.StringIO()
        ch = StdoutChannel(
            NotifyCfg(name="crit-only", type="stdout", min_severity="high", categories=["exploit-success"]),
            stream=buf,
        )
        with Outbox([ch], DecisionLog(None), workers=1) as ob:
            self.assertEqual(ob.submit(_sample_alert(sev="high", cat="campaign")), 0)
            self.assertEqual(ob.submit(_sample_alert(sev="medium", cat="exploit-success")), 0)
            self.assertEqual(ob.submit(_sample_alert(sev="critical", cat="exploit-success")), 1)
            ob.flush()
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
