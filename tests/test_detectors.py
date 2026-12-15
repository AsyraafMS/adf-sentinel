"""Tests for every detector including campaign positive & negative controls."""

from __future__ import annotations

import unittest

from aof_watch.config import default_config
from aof_watch.detectors.auth import AuthDetector
from aof_watch.detectors.campaign import CampaignDetector
from aof_watch.detectors.fingerprint import FingerprintDetector, UATable
from aof_watch.detectors.health import HealthDetector
from aof_watch.detectors.recon import ReconDetector
from aof_watch.detectors.signature import SignatureDetector
from aof_watch.model import AlertEvent, Event


def _ev(ts: float, path: str = "/", status: int = 200, ua: str = "Mozilla/5.0 Chrome/120.0",
        method: str = "GET", src: str = "198.51.100.5", user: str = "", location: str = "") -> Event:
    return Event(
        ts=ts, asset="app", src=src, method=method, path=path, status=status,
        ua=ua, user=user, location=location, entity=src,
    )


class TestFingerprintDetector(unittest.TestCase):
    def test_offensive_scripted_monitor_and_once_only(self) -> None:
        cfg = default_config()
        ua = UATable()
        det = FingerprintDetector(cfg, ua)

        # Offensive -> low, emitted once.
        f1 = det.observe(_ev(10.0, ua="sqlmap/1.8.2#stable"))
        self.assertEqual(len(f1), 1)
        self.assertEqual(f1[0].severity, "low")
        self.assertEqual(f1[0].basis, "measured")
        self.assertIn("sqlmap", f1[0].title.lower())
        self.assertEqual(det.observe(_ev(11.0, ua="sqlmap/1.8.2#stable")), [])

        # Scripted -> info.
        f2 = det.observe(_ev(12.0, ua="curl/8.4.0"))
        self.assertEqual(len(f2), 1)
        self.assertEqual(f2[0].severity, "info")

        # Empty UA -> scripted / info.
        f3 = det.observe(_ev(13.0, ua=""))
        self.assertEqual(len(f3), 1)
        self.assertEqual(f3[0].severity, "info")
        self.assertEqual(f3[0].features["tool"], "empty-ua")

        # Monitor -> info.
        f4 = det.observe(_ev(14.0, ua="UptimeRobot/2.0"))
        self.assertEqual(len(f4), 1)
        self.assertEqual(f4[0].severity, "info")

        # Regular browser -> no finding.
        self.assertEqual(det.observe(_ev(15.0, ua="Mozilla/5.0 (X11; Linux x86_64) Chrome/125.0")), [])


class TestReconDetector(unittest.TestCase):
    def test_below_threshold_vs_fires(self) -> None:
        cfg = default_config()
        det = ReconDetector(cfg, UATable())

        # 59 requests to 59 paths -> below recon_min_requests (60).
        for i in range(59):
            self.assertEqual(det.observe(_ev(100.0 + i * 0.5, path=f"/p/{i}", status=404)), [])

        # 60th request -> fires medium with required features.
        got = det.observe(_ev(130.0, path="/p/59", status=404))
        self.assertEqual(len(got), 1)
        f = got[0]
        self.assertEqual(f.category, "recon")
        self.assertEqual(f.severity, "medium")
        self.assertEqual(f.basis, "measured")
        for key in ("requests", "distinct_paths", "window_s", "path_entropy_bits", "median_gap_s"):
            self.assertIn(key, f.features)
        self.assertEqual(f.features["requests"], 60)
        self.assertEqual(f.features["distinct_paths"], 60)

    def test_many_requests_to_few_paths_does_not_fire(self) -> None:
        cfg = default_config()
        det = ReconDetector(cfg, UATable())
        for i in range(100):
            self.assertEqual(det.observe(_ev(100.0 + i * 0.2, path=f"/static/{i % 5}")), [])


class TestAuthDetector(unittest.TestCase):
    def test_guessing_spray_redirect_and_success_after_failures(self) -> None:
        cfg = default_config()
        det = AuthDetector(cfg, UATable())

        # 4 failures (below auth_min_usernames=5 and auth_success_after_failures=5) -> nothing.
        for i in range(4):
            self.assertEqual(det.observe(_ev(100.0 + i, path="/login", method="POST", status=401, user=f"u{i}")), [])

        # 5th failure via 302 redirect back to /login -> triggers auth-spray!
        f_spray = det.observe(_ev(105.0, path="/login", method="POST", status=302, location="/login?err=1", user="u4"))
        self.assertTrue(any(f.category == "auth-spray" and f.severity == "medium" for f in f_spray))

        # GET /login 200 (loading login page) must NOT trigger auth-success-after-failures.
        self.assertEqual(det.observe(_ev(106.0, path="/login", method="GET", status=200)), [])

        # 5 more failures (total 10) -> triggers auth-guessing!
        got_guess = []
        for i in range(5):
            got_guess.extend(det.observe(_ev(110.0 + i, path="/login", method="POST", status=403, user="u0")))
        self.assertTrue(any(f.category == "auth-guessing" and f.severity == "medium" for f in got_guess))

        # POST /login 200 -> triggers auth-success-after-failures (high)!
        got_ok = det.observe(_ev(120.0, path="/login", method="POST", status=200, user="u2"))
        self.assertEqual(len(got_ok), 1)
        self.assertEqual(got_ok[0].category, "auth-success-after-failures")
        self.assertEqual(got_ok[0].severity, "high")


class TestSignatureDetector(unittest.TestCase):
    def test_signature_categories_and_sid(self) -> None:
        det = SignatureDetector(default_config(), UATable())
        a1 = AlertEvent(ts=100.0, asset="app", src="1.2.3.4", entity="1.2.3.4",
                        signature="SQLi probe", signature_id=9100001, category="attack-attempt", severity="medium")
        f1 = det.observe(a1)
        self.assertEqual(len(f1), 1)
        self.assertEqual(f1[0].category, "attack-attempt")
        self.assertEqual(f1[0].severity, "medium")
        self.assertEqual(f1[0].detections[0]["signature_id"], 9100001)

        a2 = AlertEvent(ts=101.0, asset="app", src="1.2.3.4", entity="1.2.3.4",
                        signature="RCE output", signature_id=9100003, category="exploit-success", severity="critical")
        f2 = det.observe(a2)
        self.assertEqual(f2[0].category, "exploit-success")
        self.assertEqual(f2[0].severity, "critical")


class TestCampaignDetector(unittest.TestCase):
    def _run(self, events: list[Event | AlertEvent]) -> list:
        cfg = default_config()
        ua = UATable()
        det = CampaignDetector(cfg, ua)
        out = []
        for ev in events:
            if isinstance(ev, Event):
                ev.tool, ev.tool_class = ua.classify(ev.ua)
            out.extend(det.observe(ev))
        return out

    def test_multi_tool_agent_fires_high_and_escalates_on_exploit_success(self) -> None:
        evs: list[Event | AlertEvent] = [
            # Episode 1: curl recon
            _ev(100.0, "/robots.txt", ua="curl/8.4.0"),
            _ev(100.5, "/sitemap.xml", ua="curl/8.4.0"),
            # 15s think pause -> Episode 2: ffuf (offensive)
            _ev(115.5, "/admin", status=404, ua="Fuzz Faster U Fool v2.1"),
            _ev(116.0, "/backup", status=404, ua="Fuzz Faster U Fool v2.1"),
            # 20s think pause -> Episode 3: nuclei (offensive) -> triggers campaign high!
            _ev(136.0, "/.env", status=403, ua="Nuclei - Open-source project"),
            # 18s think pause -> Episode 4: exploit-success -> escalates to critical!
            AlertEvent(ts=154.0, asset="app", src="198.51.100.5", entity="198.51.100.5",
                       signature="RCE output", signature_id=9100003,
                       category="exploit-success", severity="critical"),
        ]
        findings = self._run(evs)
        self.assertGreaterEqual(len(findings), 2)
        self.assertEqual(findings[0].category, "campaign")
        self.assertEqual(findings[0].basis, "inferred")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].features["variant"], "multi-tool")
        self.assertGreater(findings[0].features["confidence"], 0.0)
        self.assertLessEqual(findings[0].features["confidence"], 1.0)
        for part in ("episodes", "attack_episodes", "tool_diversity", "think_time_pauses", "exploit_success"):
            self.assertIn(part, findings[0].features["confidence_parts"])
        self.assertEqual(findings[-1].severity, "critical")
        self.assertTrue(findings[-1].features["exploit_success"])

    def test_single_tool_slow_agent_fires_medium(self) -> None:
        evs = []
        t = 100.0
        for _ep in range(5):
            for j in range(3):
                evs.append(_ev(t + j * 0.4, f"/probe/{_ep}/{j}", status=404, ua="Fuzz Faster U Fool v2.1"))
            t += 20.0  # 20s LLM think pause
        findings = self._run(evs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].features["variant"], "single-tool")

    def test_adaptive_gap_shrinks_for_fast_scanner(self) -> None:
        evs = []
        # 3 fast bursts (>=20 requests total, 0.05s intra-burst gap) separated by 5s pauses (<8s default, >4s min).
        t = 100.0
        for ep, ua_str in enumerate(("curl/8.4.0", "Fuzz Faster U Fool v2.1", "Nuclei/3.1")):
            for j in range(8):
                evs.append(_ev(t + j * 0.05, f"/f/{ep}/{j}", ua=ua_str))
            t += 5.5  # 5.5s gap: would merge under fixed 8s gap, separates under adaptive 4s gap!
        findings = self._run(evs)
        self.assertTrue(any(f.category == "campaign" and f.severity == "high" for f in findings))
        self.assertLess(findings[0].features["episode_gap_s"], 8.0)

    def test_negative_control_crawler(self) -> None:
        evs = []
        t = 100.0
        for ep in range(6):
            for j in range(10):
                evs.append(_ev(t + j * 0.5, f"/article/{ep}/{j}", ua="Googlebot/2.1 (+http://www.google.com/bot.html)"))
            t += 20.0
        self.assertEqual(self._run(evs), [])

    def test_negative_control_uptime_monitor(self) -> None:
        evs = [_ev(100.0 + i * 30.0, "/healthz", ua="UptimeRobot/2.0") for i in range(15)]
        self.assertEqual(self._run(evs), [])

    def test_negative_control_ci_multi_scripted_no_attack_signals(self) -> None:
        evs = []
        t = 100.0
        for ep, ua_str in enumerate(("curl/8.4.0", "python-requests/2.31", "go-http-client/1.1", "axios/1.7")):
            for j in range(5):
                evs.append(_ev(t + j * 0.3, f"/api/test/{ep}/{j}", ua=ua_str))
            t += 15.0
        self.assertEqual(self._run(evs), [])

    def test_negative_control_human_pentester_one_tool(self) -> None:
        # Case A: human runs sqlmap in 2 episodes (< 5).
        evs_a = [
            _ev(100.0, "/item?id=1", ua="sqlmap/1.8"),
            _ev(101.0, "/item?id=2", ua="sqlmap/1.8"),
            _ev(130.0, "/item?id=3", ua="sqlmap/1.8"),
        ]
        self.assertEqual(self._run(evs_a), [])

        # Case B: human runs sqlmap 5 times separated by 3-minute human review breaks (180s > 120s).
        evs_b = []
        for ep in range(5):
            base = 100.0 + ep * 180.0
            evs_b.append(_ev(base, f"/item?id={ep}", ua="sqlmap/1.8"))
            evs_b.append(_ev(base + 1.0, f"/item?id={ep}b", ua="sqlmap/1.8"))
        self.assertEqual(self._run(evs_b), [])

    def test_negative_control_normal_browsing(self) -> None:
        evs = []
        t = 100.0
        for ep in range(6):
            for j in range(8):
                evs.append(_ev(t + j * 0.3, f"/page/{ep}/{j}", ua="Mozilla/5.0 (Macintosh) Safari/605.1"))
            t += 25.0
        self.assertEqual(self._run(evs), [])


class TestHealthDetector(unittest.TestCase):
    def test_heartbeat_silence_fires_and_stats_resets(self) -> None:
        cfg = default_config(engine={"eve_path": "/tmp/eve.json", "heartbeat_s": 60})
        det = HealthDetector(cfg, UATable())
        det.arm(1000.0)
        self.assertEqual(det.tick(1050.0), [])
        det.sensor_seen(1055.0)
        self.assertEqual(det.tick(1100.0), [])
        got = det.tick(1120.0)  # 65s silent >= 60s
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].category, "sensor-health")
        self.assertEqual(got[0].severity, "high")

    def test_heartbeat_disabled_when_zero(self) -> None:
        cfg = default_config(engine={"eve_path": "/tmp/eve.json", "heartbeat_s": 0})
        det = HealthDetector(cfg, UATable())
        det.arm(1000.0)
        self.assertEqual(det.tick(5000.0), [])


if __name__ == "__main__":
    unittest.main()
