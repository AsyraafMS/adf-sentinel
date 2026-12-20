"""Tests for v0.8 evasion-resistant signals: distributed recon and static-less automation."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from adf_sentinel.config import ConfigError, config_from_dict, default_config
from adf_sentinel.dashboard.data import build_summary
from adf_sentinel.detectors.automation import AutomationDetector
from adf_sentinel.detectors.base import ORDER
from adf_sentinel.detectors.distributed import DistributedDetector
from adf_sentinel.detectors.fingerprint import UATable
from adf_sentinel.engine import Engine
from adf_sentinel.evaluation.replay import replay_lines
from adf_sentinel.model import CATEGORIES, AlertEvent, Event, LivenessEvent


def _ev(
    ts: float,
    path: str = "/api/v1/item",
    *,
    status: int = 200,
    ua: str = "Mozilla/5.0 (X11; Linux x86_64) Chrome/125.0",
    method: str = "GET",
    src: str = "198.51.100.10",
    asset: str = "app",
    query: str = "",
) -> Event:
    return Event(
        ts=ts,
        asset=asset,
        src=src,
        method=method,
        path=path,
        query=query,
        status=status,
        ua=ua,
        bytes=256,
        entity=src,
    )


class TestDistributedDetector(unittest.TestCase):
    def test_three_sources_five_paths_fires_medium_inferred(self) -> None:
        cfg = default_config()
        det = DistributedDetector(cfg, UATable())

        # Non-Event inputs are ignored.
        self.assertEqual(det.observe(LivenessEvent(ts=10.0)), [])
        self.assertEqual(
            det.observe(AlertEvent(ts=11.0, asset="app", src="1.2.3.4", entity="1.2.3.4",
                                   signature="x", signature_id=1)),
            [],
        )

        # 3 sources, each probing 5 distinct 404 paths within 300s (browser UA -> UA-agnostic).
        findings = []
        t = 100.0
        for s_idx, ip in enumerate(("198.51.100.1", "198.51.100.2", "198.51.100.3")):
            for p_idx in range(5):
                findings.extend(
                    det.observe(_ev(t, f"/probe/{s_idx}/{p_idx}", status=404, src=ip))
                )
                t += 1.0

        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.category, "recon")
        self.assertEqual(f.severity, "medium")
        self.assertEqual(f.basis, "inferred")
        self.assertEqual(f.key, "distributed|app")
        self.assertIn("Distributed reconnaissance against app:", f.title)
        self.assertIn("3 sources", f.title)
        self.assertIn("15 paths", f.title)
        self.assertEqual(f.detections[0]["rule"], "adfs:distributed")
        self.assertEqual(f.features["sources"], 3)
        self.assertEqual(f.features["paths"], 15)
        self.assertEqual(f.features["window_s"], 300.0)
        self.assertEqual(f.features["top_sources"], ["198.51.100.1", "198.51.100.2", "198.51.100.3"])
        self.assertEqual(len(f.evidence), 2)
        self.assertNotEqual(f.evidence[0]["entity"], f.evidence[1]["entity"])
        self.assertTrue(f.recommended)

    def test_two_sources_does_not_fire(self) -> None:
        det = DistributedDetector(default_config(), UATable())
        findings = []
        t = 100.0
        for s_idx, ip in enumerate(("198.51.100.1", "198.51.100.2")):
            for p_idx in range(8):
                findings.extend(det.observe(_ev(t, f"/scan/{s_idx}/{p_idx}", status=404, src=ip)))
                t += 0.5
        self.assertEqual(findings, [])

    def test_benign_200_browsing_does_not_fire(self) -> None:
        det = DistributedDetector(default_config(), UATable())
        findings = []
        t = 100.0
        for ip in ("198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13"):
            for p_idx in range(8):
                findings.extend(det.observe(_ev(t, f"/page/{p_idx}", status=200, src=ip)))
                t += 1.0
        self.assertEqual(findings, [])

    def test_three_sources_only_three_distinct_paths_does_not_fire(self) -> None:
        det = DistributedDetector(default_config(), UATable())
        findings = []
        t = 100.0
        paths = ("/only/a", "/only/b", "/only/c")
        for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
            for i in range(6):
                findings.extend(det.observe(_ev(t, paths[i % 3], status=404, src=ip)))
                t += 1.0
        self.assertEqual(findings, [])

    def test_window_expiry_pruned_does_not_fire(self) -> None:
        det = DistributedDetector(default_config(), UATable())
        # Sources 1 and 2 probe at t=100..110.
        for ip in ("198.51.100.1", "198.51.100.2"):
            for i in range(5):
                self.assertEqual(det.observe(_ev(100.0 + i, f"/old/{ip}/{i}", status=404, src=ip)), [])
        # Source 3 arrives at t=450 (> 300s after t=110) -> sources 1 & 2 are pruned.
        findings = []
        for i in range(5):
            findings.extend(det.observe(_ev(450.0 + i, f"/new/{i}", status=404, src="198.51.100.3")))
        self.assertEqual(findings, [])

    def test_cooldown_suppresses_within_60s_and_reemits_after(self) -> None:
        det = DistributedDetector(default_config(), UATable())
        # Trigger at t=115.
        got = []
        for s_idx, ip in enumerate(("198.51.100.1", "198.51.100.2", "198.51.100.3")):
            for i in range(5):
                got.extend(det.observe(_ev(100.0 + s_idx * 5 + i, f"/p/{s_idx}/{i}", status=404, src=ip)))
        self.assertEqual(len(got), 1)
        fired_ts = got[0].ts

        # Within 60s -> suppressed by cooldown.
        self.assertEqual(det.observe(_ev(fired_ts + 30.0, "/p/extra1", status=404, src="198.51.100.3")), [])

        # After 60s -> re-emits.
        reemit = det.observe(_ev(fired_ts + 61.0, "/p/extra2", status=404, src="198.51.100.3"))
        self.assertEqual(len(reemit), 1)
        self.assertEqual(reemit[0].key, "distributed|app")

    def test_union_of_paths_across_sources_fires(self) -> None:
        # Each source hits only 2 distinct paths across 5 requests (< 5 paths individually),
        # but the combined union across the 3 sources is 6 distinct paths (>= 5) -> fires!
        det = DistributedDetector(default_config(), UATable())
        source_paths = {
            "198.51.100.1": ("/u/0", "/u/1"),
            "198.51.100.2": ("/u/2", "/u/3"),
            "198.51.100.3": ("/u/4", "/u/5"),
        }
        findings = []
        t = 100.0
        for ip, pair in source_paths.items():
            for i in range(5):
                findings.extend(det.observe(_ev(t, pair[i % 2], status=404, src=ip)))
                t += 1.0
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].features["sources"], 3)
        self.assertEqual(findings[0].features["paths"], 6)

    def test_snapshot_restore_roundtrip_and_prune(self) -> None:
        cfg = default_config()
        ua = UATable()
        det1 = DistributedDetector(cfg, ua)

        # Feed 2 sources into det1 and checkpoint.
        for ip in ("198.51.100.1", "198.51.100.2"):
            for i in range(5):
                self.assertEqual(det1.observe(_ev(100.0 + i, f"/s/{ip}/{i}", status=404, src=ip)), [])
        snap = det1.snapshot()

        # Restore into a fresh detector and add the 3rd source -> fires!
        det2 = DistributedDetector(cfg, ua)
        det2.restore(snap)
        got = []
        for i in range(5):
            got.extend(det2.observe(_ev(120.0 + i, f"/s/3/{i}", status=404, src="198.51.100.3")))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].features["sources"], 3)
        self.assertEqual(len(got[0].evidence), 2)

        # Snapshot with active cooldown -> restored detector honors cooldown within 60s.
        snap2 = det2.snapshot()
        det3 = DistributedDetector(cfg, ua)
        det3.restore(snap2)
        self.assertEqual(det3.observe(_ev(140.0, "/s/3/extra", status=404, src="198.51.100.3")), [])

        # Prune far in the future clears idle buckets and cooldowns.
        det3.prune(1000.0)
        self.assertEqual(len(det3.store), 0)

    def test_order_independence_from_campaign_and_entity_cap(self) -> None:
        self.assertLess(ORDER.index("recon"), ORDER.index("distributed"))
        self.assertLess(ORDER.index("distributed"), ORDER.index("campaign"))

        # Running full Engine on distributed recon produces recon and never campaign.
        cfg = default_config(policy={"kill_switch_file": ""})
        eng = Engine(cfg)
        alerts = []
        t = 100.0
        for s_idx, ip in enumerate(("198.51.100.1", "198.51.100.2", "198.51.100.3")):
            for i in range(6):
                alerts.extend(eng.process_event(_ev(t, f"/d/{s_idx}/{i}", status=404, src=ip), replay=True))
                t += 1.0
        cats = [a["category"] for a in alerts]
        self.assertIn("recon", cats)
        self.assertNotIn("campaign", cats)

        # Memory bound: entity cap per asset evicts oldest entities.
        det = DistributedDetector(cfg, UATable())
        det.max_entities = 5
        for i in range(10):
            det.observe(_ev(100.0 + i, "/p/0", status=404, src=f"198.51.100.{i}"))
        st = det.store.peek(("app",))
        self.assertIsNotNone(st)
        self.assertEqual(len(st.entities), 5)


class TestAutomationDetector(unittest.TestCase):
    def test_26_api_requests_no_static_fires_low_with_redaction(self) -> None:
        det = AutomationDetector(default_config(), UATable())
        findings = []
        for i in range(26):
            findings.extend(
                det.observe(
                    _ev(
                        100.0 + i,
                        f"/api/v1/resource/{i % 8}",
                        query="api_key=TopSecretKey999",
                        status=200,
                        ua="AcmeApiClient/2.0",
                        src="203.0.113.50",
                    )
                )
            )
        # Fires once at request 25; request 26 is within 60s cooldown.
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.category, "automation")
        self.assertEqual(f.severity, "low")
        self.assertEqual(f.basis, "inferred")
        self.assertEqual(f.key, "automation|app|203.0.113.50")
        self.assertIn("Automated client behaviour: 25 requests", f.title)
        self.assertIn("no static assets", f.title)
        self.assertIn("8 distinct paths against app in 60s", f.title)
        self.assertEqual(f.detections[0]["rule"], "adfs:automation")
        self.assertEqual(
            f.features,
            {"requests": 25, "distinct_paths": 8, "static_requests": 0, "window_s": 60.0},
        )
        self.assertEqual(len(f.evidence), 2)
        self.assertNotIn("TopSecretKey999", json.dumps(f.evidence))
        self.assertTrue(f.recommended)

    def test_one_static_request_suppresses_detection(self) -> None:
        # Page-loading browser fetching a single .js asset (or .CSS / .js?v=2) must NOT fire.
        for static_path in ("/static/app.js", "/assets/SITE.CSS", "/bundle.js?v=42"):
            det = AutomationDetector(default_config(), UATable())
            findings = []
            findings.extend(det.observe(_ev(100.0, static_path, status=200, src="203.0.113.51")))
            for i in range(26):
                findings.extend(
                    det.observe(_ev(101.0 + i, f"/api/item/{i % 8}", status=200, src="203.0.113.51"))
                )
            self.assertEqual(findings, [], f"unexpected firing with static asset {static_path}")

    def test_below_min_requests_and_below_distinct_paths_do_not_fire(self) -> None:
        # 10 requests (< 25) -> no.
        det1 = AutomationDetector(default_config(), UATable())
        got1 = []
        for i in range(10):
            got1.extend(det1.observe(_ev(100.0 + i, f"/api/{i}", status=200)))
        self.assertEqual(got1, [])

        # 26 requests across only 4 distinct paths (< 5) -> no.
        det2 = AutomationDetector(default_config(), UATable())
        got2 = []
        for i in range(26):
            got2.extend(det2.observe(_ev(100.0 + i, f"/api/{i % 4}", status=200)))
        self.assertEqual(got2, [])

    def test_window_expiry_and_cooldown(self) -> None:
        # Spread 26 requests at 3s intervals (78s span -> at most 21 requests in any 60s window) -> no.
        det_slow = AutomationDetector(default_config(), UATable())
        got_slow = []
        for i in range(26):
            got_slow.extend(det_slow.observe(_ev(100.0 + i * 3.0, f"/api/{i % 8}", status=200)))
        self.assertEqual(got_slow, [])

        # Cooldown: fires at t=124, suppressed at t=150, re-emits at t=186 (with 25 in-window events).
        det = AutomationDetector(default_config(), UATable())
        got = []
        for i in range(25):
            got.extend(det.observe(_ev(100.0 + i, f"/api/{i % 8}", status=200)))
        self.assertEqual(len(got), 1)
        self.assertEqual(det.observe(_ev(150.0, "/api/extra", status=200)), [])

        # New burst after 60s cooldown expires -> re-emits.
        reemit = []
        for i in range(25):
            reemit.extend(det.observe(_ev(190.0 + i * 0.5, f"/api/{i % 8}", status=200)))
        self.assertEqual(len(reemit), 1)

    def test_spoofed_browser_fires_offensive_ua_skipped_and_snapshot_restore(self) -> None:
        cfg = default_config()
        ua = UATable()

        # Known offensive UA (ffuf) is skipped to avoid redundant alerts alongside tool-fingerprint.
        det_off = AutomationDetector(cfg, ua)
        got_off = []
        for i in range(30):
            got_off.extend(det_off.observe(_ev(100.0 + i, f"/dir/{i}", status=404, ua="Fuzz Faster U Fool v2.1")))
        self.assertEqual(got_off, [])

        # Spoofed Chrome UA with 0 static fetches DOES fire, and survives snapshot/restore!
        det1 = AutomationDetector(cfg, ua)
        for i in range(20):
            self.assertEqual(det1.observe(_ev(100.0 + i, f"/api/{i % 6}", status=200)), [])
        snap = det1.snapshot()

        det2 = AutomationDetector(cfg, ua)
        det2.restore(snap)
        got = []
        for i in range(20, 25):
            got.extend(det2.observe(_ev(100.0 + i, f"/api/{i % 6}", status=200)))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].category, "automation")
        det2.prune(500.0)
        self.assertEqual(len(det2.store), 0)


class TestEvasionConfigAndDashboard(unittest.TestCase):
    def test_evasion_config_defaults_and_validation_errors(self) -> None:
        self.assertIn("automation", CATEGORIES)
        self.assertIn("recon", CATEGORIES)

        cfg = config_from_dict({})
        self.assertEqual(cfg.detect["distributed_window_s"], 300.0)
        self.assertEqual(cfg.detect["distributed_min_sources"], 3)
        self.assertEqual(cfg.detect["distributed_min_paths"], 5)
        self.assertEqual(cfg.detect["automation_window_s"], 60.0)
        self.assertEqual(cfg.detect["automation_min_requests"], 25)
        self.assertIn(".js", cfg.detect["automation_static_extensions"])
        self.assertIn(".css", cfg.detect["automation_static_extensions"])
        self.assertEqual(len(cfg.detect["automation_static_extensions"]), 13)

        # Valid overrides (uppercase extension normalised to lowercase).
        cfg_ok = config_from_dict({
            "detect": {
                "distributed_window_s": 120,
                "distributed_min_sources": 2,
                "distributed_min_paths": 3,
                "automation_window_s": 30,
                "automation_min_requests": 10,
                "automation_static_extensions": [".CSS", ".js"],
            }
        })
        self.assertEqual(cfg_ok.detect["distributed_min_sources"], 2)
        self.assertEqual(cfg_ok.detect["automation_static_extensions"], [".css", ".js"])

        # Bad scalar values rejected.
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "detect": {
                    "distributed_window_s": 0,
                    "distributed_min_sources": 1,
                    "distributed_min_paths": 0,
                    "automation_window_s": 0,
                    "automation_min_requests": 0,
                    "automation_static_extensions": [],
                }
            })
        joined = " ".join(ctx.exception.errors)
        for key in (
            "distributed_window_s",
            "distributed_min_sources",
            "distributed_min_paths",
            "automation_window_s",
            "automation_min_requests",
            "automation_static_extensions",
        ):
            self.assertIn(key, joined)

        # Bad static extension entries rejected (no leading dot, bare dot, non-string).
        for bad_exts in (["css"], ["."], [123], [".css", "no-dot"]):
            with self.assertRaises(ConfigError) as ctx_ext:
                config_from_dict({"detect": {"automation_static_extensions": bad_exts}})
            self.assertTrue(any("automation_static_extensions" in e for e in ctx_ext.exception.errors))

    def test_dashboard_summary_picks_up_automation_category(self) -> None:
        cfg = default_config(policy={"kill_switch_file": ""})
        lines = [
            json.dumps({
                "time_iso8601": f"2026-12-15T10:00:{i:02d}Z",
                "remote_addr": "203.0.113.90",
                "request_method": "GET",
                "request_uri": f"/api/v1/feed/{i % 6}.json",
                "status": 200,
                "http_user_agent": "DataSyncBot/1.0",
                "http_host": "app.example.org",
            })
            for i in range(30)
        ]
        res = replay_lines(cfg, lines, notify=False)
        self.assertEqual(res.by_category.get("automation"), 1)

        with tempfile.TemporaryDirectory() as td:
            alerts_path = os.path.join(td, "alerts.jsonl")
            with open(alerts_path, "w", encoding="utf-8") as fh:
                for alert in res.alerts:
                    fh.write(json.dumps(alert) + "\n")
            summary = build_summary([alerts_path])
            self.assertEqual(summary["totals"]["by_category"].get("automation"), 1)


if __name__ == "__main__":
    unittest.main()
