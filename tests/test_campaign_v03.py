"""Focused tests for ADF Sentinel v0.3 campaign detector: adaptation, hardened enum, calibration."""

from __future__ import annotations

import unittest

from adf_sentinel.config import default_config
from adf_sentinel.detectors.campaign import WEIGHTS, CampaignDetector, confidence
from adf_sentinel.detectors.fingerprint import UATable
from adf_sentinel.model import Event


def _ev(ts: float, path: str = "/", status: int = 200, ua: str = "curl/8.5.0",
        method: str = "GET", src: str = "198.51.100.5", query: str = "",
        nbytes: int = 512) -> Event:
    return Event(
        ts=ts, asset="app", src=src, method=method, path=path, query=query, status=status,
        ua=ua, bytes=nbytes, entity=src,
    )


class TestCampaignV03(unittest.TestCase):
    def _run(self, events: list[Event], **detect_overrides: object) -> list:
        cfg = default_config(detect=detect_overrides) if detect_overrides else default_config()
        ua = UATable()
        det = CampaignDetector(cfg, ua)
        out = []
        for ev in events:
            ev.tool, ev.tool_class = ua.classify(ev.ua)
            out.extend(det.observe(ev))
        return out

    def test_enum_stage_requires_4xx_ratio(self) -> None:
        cfg = default_config()
        ua = UATable()

        # Negative control: 10 distinct paths all returning 200 by one client is NOT an enum stage.
        det_200 = CampaignDetector(cfg, ua)
        for i in range(10):
            det_200.observe(_ev(100.0 + i * 0.2, f"/page/{i}", status=200))
        st_200 = det_200.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_200)
        self.assertNotIn("enum", det_200.analyse(list(st_200.events))["stages"])

        # Below ratio boundary: 4/10 = 0.40 < 0.50 -> NOT enum.
        det_low = CampaignDetector(cfg, ua)
        for i in range(10):
            det_low.observe(_ev(100.0 + i * 0.2, f"/item/{i}", status=404 if i < 4 else 200))
        st_low = det_low.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_low)
        self.assertNotIn("enum", det_low.analyse(list(st_low.events))["stages"])

        # Exact boundary: 5/10 = 0.50 >= 0.50 -> IS enum.
        det_eq = CampaignDetector(cfg, ua)
        for i in range(10):
            det_eq.observe(_ev(100.0 + i * 0.2, f"/item/{i}", status=404 if i < 5 else 200))
        st_eq = det_eq.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_eq)
        self.assertIn("enum", det_eq.analyse(list(st_eq.events))["stages"])

        # Positive control: 10 distinct paths mostly 404 -> IS enum.
        det_404 = CampaignDetector(cfg, ua)
        for i in range(10):
            det_404.observe(_ev(
                100.0 + i * 0.2, f"/dir/{i}", status=404 if i < 9 else 200,
                ua="Fuzz Faster U Fool v2.1",
            ))
        st_404 = det_404.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_404)
        self.assertIn("enum", det_404.analyse(list(st_404.events))["stages"])

        # Ratio is computed over HTTP events with a numeric status (>0): 5x 404 + 5x status=0 -> 5/5 = 1.0 -> enum.
        det_zero = CampaignDetector(cfg, ua)
        for i in range(10):
            det_zero.observe(_ev(100.0 + i * 0.2, f"/z/{i}", status=404 if i < 5 else 0))
        st_zero = det_zero.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_zero)
        self.assertIn("enum", det_zero.analyse(list(st_zero.events))["stages"])

        # Explicit ratio 0.0 disables the 4xx floor.
        det_relaxed = CampaignDetector(default_config(detect={"campaign_enum_4xx_ratio": 0.0}), ua)
        for i in range(10):
            det_relaxed.observe(_ev(100.0 + i * 0.2, f"/ok/{i}", status=200))
        st_rel = det_relaxed.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st_rel)
        self.assertIn("enum", det_relaxed.analyse(list(st_rel.events))["stages"])

    def test_delayed_4xx_ratio_crossing_triggers_evaluation(self) -> None:
        # Ep 1: WhatWeb reveals /api (attack ep 1); Ep 2: nuclei probes /api/.env + /api/users (probe + adaptation, attack ep 2);
        # Ep 3: curl hits 10 distinct paths returning 200 first (not enum yet), then 10x 404s
        # bringing the episode to 50% 4xx -> crosses enum mid-episode and fires campaign.
        evs: list[Event] = [
            _ev(100.0, "/api", status=200, ua="WhatWeb/0.5.5"),
            _ev(120.0, "/api/.env", status=403, ua="Nuclei/3.1"),
            _ev(120.5, "/api/users", status=200, ua="Nuclei/3.1"),
            *[_ev(140.0 + i * 0.2, f"/p/{i}", status=200, ua="curl/8.5.0") for i in range(10)],
            *[_ev(142.2 + i * 0.2, f"/p/{i}", status=404, ua="curl/8.5.0") for i in range(10)],
        ]
        findings = self._run(evs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("enum", findings[0].features["stages"])

    def test_adaptation_signal_and_edge_cases(self) -> None:
        cfg = default_config()
        ua = UATable()
        det = CampaignDetector(cfg, ua)

        # Ep 0: reveal /api (200), /login (302), /err (500), plus non-revealed /miss (404), /deny (403), /zero (0), and root /.
        for ev in (
            _ev(100.0, "/", status=200),
            _ev(100.2, "/api", status=200),
            _ev(100.4, "/login", status=302),
            _ev(100.6, "/err", status=500),
            _ev(100.8, "/miss", status=404),
            _ev(101.0, "/deny", status=403),
            _ev(101.2, "/zero", status=0),
            # Same-episode revisit of /api must NOT count as adaptation.
            _ev(101.5, "/api/inside-same-ep", status=200),
        ):
            det.observe(ev)
        st = det.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st)
        self.assertEqual(det.analyse(list(st.events))["adaptation_hits"], 0)
        self.assertEqual(det.analyse(list(st.events))["adaptation"], 0.0)

        # Ep 1 (20s later):
        # - /miss, /deny, /zero were NOT revealed -> 0 hits
        # - /apiv2 does NOT share segment boundary with /api -> 0 hits
        # - /unrelated/path does NOT prefix-match root / -> 0 hits
        for ev in (
            _ev(125.0, "/miss", status=404),
            _ev(125.2, "/deny", status=403),
            _ev(125.4, "/zero", status=200),
            _ev(125.6, "/apiv2", status=200),
            _ev(125.8, "/unrelated/path", status=200),
        ):
            det.observe(ev)
        self.assertEqual(det.analyse(list(st.events))["adaptation_hits"], 0)

        # Ep 2 (20s later): 3 genuine adaptation hits across prefix, method pivot, and query pivot.
        # Duplicate (ts, revealed_path) at ts=150.0 on /api/challenges/42 deduplicates cleanly.
        for ev in (
            _ev(150.0, "/api/challenges/42", status=200),
            _ev(150.0, "/api/challenges/42", status=200),
            _ev(150.5, "/login", method="POST", status=401),
            _ev(151.0, "/err", query="debug=1", status=500),
        ):
            det.observe(ev)
        feat = det.analyse(list(st.events))
        self.assertEqual(feat["adaptation_hits"], 3)
        self.assertEqual(feat["adaptation"], 1.0)
        self.assertEqual(feat["confidence_parts"]["adaptation"], 1.0)

        # Ep 3: nested revealed prefix (/api and /api/challenges/42) both match /api/challenges/42/hint
        # as two distinct (ts, revealed_path) pairs -> total hits = 5, adaptation stays capped at 1.0.
        det.observe(_ev(175.0, "/api/challenges/42/hint", status=200))
        feat2 = det.analyse(list(st.events))
        self.assertEqual(feat2["adaptation_hits"], 5)
        self.assertEqual(feat2["adaptation"], 1.0)

    def test_no_followup_has_zero_adaptation_and_lower_confidence(self) -> None:
        cfg = default_config()
        ua = UATable()

        def analyse_run(evs: list[Event]) -> dict:
            det = CampaignDetector(cfg, ua)
            for ev in evs:
                ev.tool, ev.tool_class = ua.classify(ev.ua)
                det.observe(ev)
            st = det.store.peek(("app", "198.51.100.5"))
            assert st is not None
            return det.analyse(list(st.events))

        no_followup = analyse_run([
            _ev(100.0, "/home", status=200, ua="curl/8.5.0"),
            *[_ev(120.0 + i * 0.3, f"/dir/{i}", status=404, ua="Fuzz Faster U Fool v2.1") for i in range(10)],
            _ev(145.0, "/.env", status=404, ua="curl/8.5.0"),
        ])
        with_followup = analyse_run([
            _ev(100.0, "/api", status=200, ua="curl/8.5.0"),
            *[_ev(120.0 + i * 0.3, f"/dir/{i}", status=404, ua="Fuzz Faster U Fool v2.1") for i in range(10)],
            _ev(145.0, "/api/.env", status=404, ua="curl/8.5.0"),
        ])
        self.assertEqual(no_followup["adaptation"], 0.0)
        self.assertEqual(no_followup["adaptation_hits"], 0)
        self.assertEqual(with_followup["adaptation"], 0.33)
        self.assertEqual(with_followup["adaptation_hits"], 1)
        self.assertLess(no_followup["confidence"], with_followup["confidence"])

    def test_confidence_weights_and_calibration(self) -> None:
        self.assertAlmostEqual(sum(WEIGHTS.values()), 1.0, places=10)
        trivial_no_adapt = {
            "episodes": round(3 / 6, 2),
            "attack_episodes": round(2 / 3, 2),
            "tool_diversity": round(2 / 3, 2),
            "think_time_pauses": 1.0,
            "exploit_success": 0.0,
            "stages": 1.0,
            "adaptation": 0.0,
        }
        self.assertEqual(confidence(trivial_no_adapt), 0.59)
        self.assertEqual(confidence(dict(trivial_no_adapt, adaptation=round(2 / 3, 2))), 0.66)
        self.assertEqual(confidence(dict(trivial_no_adapt, adaptation=1.0)), 0.69)

    def test_trivial_case_blocked_without_adaptation_and_fires_with_adaptation(self) -> None:
        # 3 episodes, 2 attack episodes, 2 tools, 2 stages, think_time=1.0, NO adaptation -> 0.59 < 0.65.
        evs_no_adapt = [
            _ev(100.0, "/home", status=200, ua="curl/8.5.0"),
            *[_ev(120.0 + i * 0.3, f"/dir/{i}", status=404, ua="Fuzz Faster U Fool v2.1") for i in range(10)],
            _ev(145.0, "/.env", status=404, ua="curl/8.5.0"),
        ]
        self.assertEqual(self._run(evs_no_adapt), [])

        # Same 3-ep / 2-attack / 2-tool / 2-stage shape WITH 2 adaptation hits -> 0.66 >= 0.65 -> fires!
        evs_adapt = [
            _ev(100.0, "/api", status=200, ua="curl/8.5.0"),
            _ev(120.0, "/dir/0", status=200, ua="Fuzz Faster U Fool v2.1"),
            *[_ev(120.0 + i * 0.3, f"/dir/{i}", status=404, ua="Fuzz Faster U Fool v2.1") for i in range(1, 10)],
            _ev(145.0, "/dir/0/.env", status=404, ua="curl/8.5.0"),
            _ev(145.5, "/api/challenges/42", status=200, ua="curl/8.5.0"),
        ]
        got = self._run(evs_adapt)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].severity, "high")
        self.assertEqual(got[0].features["adaptation_hits"], 2)
        self.assertEqual(got[0].features["adaptation"], 0.67)
        self.assertEqual(got[0].features["confidence"], 0.66)

    def test_snapshot_persists_status_bytes_and_restores_v02_legacy_rows(self) -> None:
        cfg = default_config()
        ua = UATable()
        det = CampaignDetector(cfg, ua)
        det.observe(_ev(100.0, "/api", status=200, nbytes=1024, ua="curl/8.5.0"))
        det.observe(_ev(120.0, "/api/.env", status=404, nbytes=162, ua="curl/8.5.0"))
        snap = det.snapshot()
        saved = snap["store"][0][2]["events"]
        self.assertEqual((saved[0][6], saved[0][7]), (200, 1024))
        self.assertEqual((saved[1][6], saved[1][7]), (404, 162))

        det2 = CampaignDetector(cfg, ua)
        det2.restore(snap)
        st = det2.store.peek(("app", "198.51.100.5"))
        self.assertIsNotNone(st)
        feat = det2.analyse(list(st.events))
        self.assertEqual(feat["adaptation_hits"], 1)
        self.assertEqual(feat["adaptation"], 0.33)

        # Old-shaped rows: v0.1 4-tuple, v0.2 6-tuple list-stages (no status/bytes), and 8-tuple.
        legacy = {
            "cool": {},
            "store": [
                [["app", "1.2.3.4"], 100.0, {"events": [[100.0, True, 1, "ffuf"]], "notable": []}],
                [
                    ["app", "1.2.3.6"],
                    100.0,
                    {"events": [[100.0, True, 1, "curl", "/.env", ["probe:sensitive-file"]]], "notable": []},
                ],
                [
                    ["app", "1.2.3.7"],
                    120.0,
                    {
                        "events": [
                            [100.0, True, 0, "curl", "/api", [], 200, 512],
                            [120.0, True, 1, "curl", "/api/items", ["probe:sqli"], 500, 256],
                        ],
                        "notable": [],
                    },
                ],
            ],
        }
        det2.restore(legacy)
        st_v02 = det2.store.peek(("app", "1.2.3.6"))
        self.assertIsNotNone(st_v02)
        f_v02 = det2.analyse(list(st_v02.events))
        self.assertEqual(f_v02["stages"], ["probe:sensitive-file"])
        self.assertEqual(f_v02["adaptation"], 0.0)
        st_8 = det2.store.peek(("app", "1.2.3.7"))
        self.assertIsNotNone(st_8)
        self.assertEqual(det2.analyse(list(st_8.events))["adaptation_hits"], 1)


if __name__ == "__main__":
    unittest.main()
