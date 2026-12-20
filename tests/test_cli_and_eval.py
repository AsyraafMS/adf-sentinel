"""End-to-end tests: replay determinism, late dropping, run --once/--resume, CLI, score, eval."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest

from adf_sentinel import ALERT_SCHEMA
from adf_sentinel.cli import main as cli_main
from adf_sentinel.clock import EventClock
from adf_sentinel.config import default_config
from adf_sentinel.evaluation.replay import replay_files, replay_lines
from adf_sentinel.evaluation.score import score_window

REQUIRED_ALERT_KEYS = {
    "schema", "id", "type", "created_utc", "severity", "category", "title", "basis",
    "asset", "source", "first_utc", "last_utc", "count", "detections", "evidence",
    "features", "recommended", "policy", "suppressed_before",
}


class TestEventClock(unittest.TestCase):
    def test_per_input_watermark_and_late_drop(self) -> None:
        clk = EventClock(allowed_lateness_s=5.0)
        self.assertTrue(clk.admit("a", 100.0))
        self.assertTrue(clk.admit("a", 96.0))   # 4s late <= 5s -> allowed
        self.assertFalse(clk.admit("a", 94.0))  # 6s late > 5s -> dropped
        self.assertEqual(clk.late_dropped, 1)
        # Independent watermark for input "b".
        self.assertTrue(clk.admit("b", 50.0))
        self.assertEqual(clk.now(), 100.0)


class TestReplayAndCLI(unittest.TestCase):
    def _build_attack_lines(self) -> list[str]:
        lines = []
        # 3 episodes with 2 tools + Suricata exploit-success + secret in query to verify redaction.
        for i in range(4):
            lines.append(json.dumps({
                "time_iso8601": f"2026-12-15T10:00:{i:02d}Z",
                "remote_addr": "198.51.100.77",
                "request_method": "GET",
                "request_uri": f"/api?token=SecretTok{i}",
                "status": 200,
                "http_user_agent": "curl/8.5.0",
                "http_host": "app.local",
                "body_bytes_sent": 100,
            }))
        for i in range(10):
            lines.append(json.dumps({
                "time_iso8601": f"2026-12-15T10:00:{20 + i:02d}Z",
                "remote_addr": "198.51.100.77",
                "request_method": "GET",
                "request_uri": f"/admin/{i}",
                "status": 404,
                "http_user_agent": "Fuzz Faster U Fool v2.1",
                "http_host": "app.local",
                "body_bytes_sent": 50,
            }))
        lines.append("this is a malformed line that must not crash")
        lines.append(json.dumps({
            "timestamp": "2026-12-15T10:00:50Z",
            "event_type": "alert",
            "src_ip": "198.51.100.77",
            "dest_ip": "127.0.0.1",
            "dest_port": 8080,
            "alert": {
                "signature": "ADFS RCE output",
                "signature_id": 9100003,
                "metadata": {"adfs_category": ["exploit-success"], "adfs_severity": ["critical"]},
            },
            "http": {"http_method": "POST", "url": "/run?password=pwned", "status": 200},
        }))
        return lines

    def test_replay_determinism_and_alert_schema(self) -> None:
        cfg = default_config(policy={"kill_switch_file": ""})
        lines = self._build_attack_lines()
        r1 = replay_lines(cfg, lines, notify=False)
        r2 = replay_lines(cfg, lines, notify=False)

        self.assertEqual(r1.malformed, 1)
        self.assertGreaterEqual(len(r1.alerts), 3)
        self.assertEqual(r1.alerts, r2.alerts)  # Byte-for-byte identical across runs!

        for alert in r1.alerts:
            self.assertEqual(set(alert.keys()), REQUIRED_ALERT_KEYS)
            self.assertEqual(alert["schema"], ALERT_SCHEMA)
            self.assertEqual(len(alert["id"]), 16)
            self.assertEqual(alert["policy"]["phase"], 1)
            self.assertEqual(alert["policy"]["decision"], "notify")
            blob = json.dumps(alert)
            self.assertNotIn("SecretTok", blob)
            self.assertNotIn("pwned", blob)

    def test_cli_check_config_test_notify_run_once_resume_score(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "access.json")
            alerts_path = os.path.join(td, "alerts.jsonl")
            cfg_path = os.path.join(td, "aof.toml")
            bad_cfg_path = os.path.join(td, "bad.toml")

            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(
                    '[engine]\n'
                    'state_dir = "./state"\n'
                    'start_at = "begin"\n'
                    '[policy]\n'
                    'min_severity = "low"\n'
                    'kill_switch_file = "./KILL"\n'
                    '[[asset]]\n'
                    'name = "app"\n'
                    'ip = "127.0.0.1"\n'
                    'ports = [8080]\n'
                    '[[access_log]]\n'
                    'name = "ingress"\n'
                    f'path = "{log_path}"\n'
                    'format = "nginx-json"\n'
                    'asset = "app"\n'
                    '[[notify]]\n'
                    'name = "audit"\n'
                    'type = "file"\n'
                    'enabled = true\n'
                    f'path = "{alerts_path}"\n'
                    'min_severity = "low"\n'
                )
            with open(bad_cfg_path, "w", encoding="utf-8") as fh:
                fh.write('unknown_section = 1\n')

            # check-config valid -> 0
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["check-config", "-c", cfg_path])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["ok"])

            # check-config invalid -> 2
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["check-config", "-c", bad_cfg_path])
            self.assertEqual(rc, 2)
            self.assertFalse(json.loads(out.getvalue())["ok"])

            # test-notify -> 0 and writes synthetic alert
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["test-notify", "-c", cfg_path, "--channel", "audit"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["ok"])
            self.assertTrue(os.path.exists(alerts_path))
            os.remove(alerts_path)

            # run --once then append more lines and run --once --resume
            lines = self._build_attack_lines()
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines[:5]) + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["run", "-c", cfg_path, "--once"])
            self.assertEqual(rc, 0)
            s1 = json.loads(out.getvalue())
            self.assertEqual(s1["events"], 5)
            self.assertTrue(os.path.exists(os.path.join(td, "state", "status.json")))
            self.assertTrue(os.path.exists(os.path.join(td, "state", "checkpoint.json")))
            self.assertTrue(os.path.exists(os.path.join(td, "state", "decisions.jsonl")))

            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "time_iso8601": "2026-12-15T10:01:00Z",
                    "remote_addr": "198.51.100.77",
                    "request_method": "GET",
                    "request_uri": "/scan",
                    "status": 404,
                    "http_user_agent": "sqlmap/1.8",
                    "http_host": "app.local",
                }) + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["run", "-c", cfg_path, "--once", "--resume"])
            self.assertEqual(rc, 0)
            s2 = json.loads(out.getvalue())
            self.assertEqual(s2["events"], 6)

            # Replay --no-notify writes pure JSONL alerts to stdout
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["replay", "-c", cfg_path, log_path, "--no-notify"])
            self.assertEqual(rc, 0)
            jsonl_alerts = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
            self.assertGreaterEqual(len(jsonl_alerts), 1)
            self.assertEqual(json.loads(err.getvalue())["events"], 6)

            # Replay with notify -> writes alerts_path; score reads it
            os.remove(alerts_path)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["replay", "-c", cfg_path, log_path])
            self.assertEqual(rc, 0)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main([
                    "score", "-c", cfg_path,
                    "--since", "2026-12-15T10:00:00Z",
                    "--until", "2026-12-15T10:05:00Z",
                    "--alerts", alerts_path,
                ])
            self.assertEqual(rc, 0)
            sc = json.loads(out.getvalue())
            self.assertGreaterEqual(sc["total_alerts"], 1)
            self.assertIsNotNone(sc["first_alert"])
            self.assertIsNotNone(sc["time_to_detect_s"])

    def test_eval_exits_nonzero_on_failed_scenario(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sc_dir = os.path.join(td, "failing")
            os.makedirs(sc_dir)
            with open(os.path.join(sc_dir, "input.jsonl"), "w", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "time_iso8601": "2026-12-15T10:00:00Z",
                    "remote_addr": "198.51.100.1",
                    "request_method": "GET",
                    "request_uri": "/",
                    "status": 200,
                    "http_user_agent": "Mozilla/5.0 Chrome/125.0",
                }) + "\n")
            with open(os.path.join(sc_dir, "expected.json"), "w", encoding="utf-8") as fh:
                json.dump({"expected": [{"category": "campaign", "severity": "high"}]}, fh)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["eval", "--scenarios", td])
            self.assertEqual(rc, 1)
            report = json.loads(out.getvalue())
            self.assertFalse(report["ok"])
            self.assertEqual(report["scenarios_failed"], 1)


if __name__ == "__main__":
    unittest.main()
