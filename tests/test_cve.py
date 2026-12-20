"""Unit and integration tests for the CVE fast path, KEV cache/sync, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from adf_sentinel.cli import main as cli_main
from adf_sentinel.config import ConfigError, config_from_dict, default_config, summary as config_summary
from adf_sentinel.detectors.cve import (
    CveDetector,
    CveRuleError,
    CveRuleTable,
    load_bundled_cve_rules,
    load_cve_rules,
    parse_cve_doc,
)
from adf_sentinel.detectors.fingerprint import UATable
from adf_sentinel.engine import Engine
from adf_sentinel.kev import KevCache, KevError, default_kev_fetch, load_kev_cache, sync_kev
from adf_sentinel.model import AlertEvent, Event, LivenessEvent


def _ev(
    ts: float,
    path: str = "/",
    *,
    query: str = "",
    method: str = "GET",
    status: int = 200,
    nbytes: int = 256,
    ua: str = "curl/8.5.0",
    asset: str = "app",
    src: str = "203.0.113.50",
    body: str = "",
    headers: dict[str, str] | None = None,
) -> Event:
    return Event(
        ts=ts,
        asset=asset,
        src=src,
        entity=src,
        method=method,
        path=path,
        query=query,
        status=status,
        bytes=nbytes,
        ua=ua,
        body=body,
        headers=dict(headers) if headers else {},
    )


class TestCveRulesLoading(unittest.TestCase):
    def test_bundled_rules_valid_and_expected_ids_present(self) -> None:
        rules = load_bundled_cve_rules()
        ids = [r.id for r in rules]
        self.assertIn("CVE-2026-142748", ids)
        self.assertIn("CVE-2026-105519", ids)
        self.assertIn("CVE-2026-145705", ids)
        # php2shell is intentionally commented-out (no reliable access-log-only signature).
        self.assertNotIn("CVE-2026-109618", ids)
        self.assertNotIn("CVE-2026-109619", ids)

    def test_user_rules_dir_adds_and_overrides_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "01-custom.toml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '[[cve]]\n'
                    'id = "CVE-2026-142748"\n'
                    'name = "NemesIIS Custom Override"\n'
                    'stacks = ["aspnet"]\n'
                    'severity = "critical"\n'
                    'pattern = "(?i)custom-nemesiis"\n'
                    '\n'
                    '[[cve]]\n'
                    'id = "CVE-2026-999999"\n'
                    'name = "Custom Hot CVE"\n'
                    'stacks = ["java"]\n'
                    'pattern = "(?i)/hot/cve-probe"\n'
                )
            rules = load_cve_rules(td)
            by_id = {r.id: r for r in rules}
            self.assertEqual(by_id["CVE-2026-142748"].name, "NemesIIS Custom Override")
            self.assertEqual(by_id["CVE-2026-142748"].severity, "critical")
            self.assertIn("CVE-2026-999999", by_id)
            self.assertIn("CVE-2026-145705", by_id)

            cfg = default_config(detect={"cve_rules_dir": td})
            self.assertIsNotNone(cfg.cve_rules)
            self.assertEqual(len(cfg.cve_rules), len(rules))

    def test_bad_regex_and_missing_fields_raise(self) -> None:
        _rules, errs = parse_cve_doc({
            "cve": [
                {"name": "Missing ID", "pattern": "foo"},
                {"id": "CVE-2026-0001", "pattern": "foo"},
                {"id": "CVE-2026-0002", "name": "Missing Pattern"},
                {"id": "CVE-2026-0003", "name": "Bad Regex", "pattern": "[unclosed"},
                {"id": "CVE-2026-0004", "name": "Bad Sev", "pattern": "ok", "severity": "extreme"},
                {"id": "CVE-2026-0005", "name": "Bad Tag", "pattern": "ok", "stacks": ["UPPER"]},
                {"id": "CVE-2026-0006", "name": "Bad Success", "pattern": "ok",
                 "success": {"statuses": [], "min_bytes": -1, "window_s": 0}},
                {"id": "CVE-2026-0007", "name": "Unknown Key", "pattern": "ok", "extra": 1},
            ]
        })
        joined = " | ".join(errs)
        self.assertIn("id is required", joined)
        self.assertIn("name is required", joined)
        self.assertIn("pattern is required", joined)
        self.assertIn("invalid regex", joined)
        self.assertIn("invalid severity", joined)
        self.assertIn("invalid tag", joined)
        self.assertIn("success.statuses", joined)
        self.assertIn("success.min_bytes", joined)
        self.assertIn("success.window_s", joined)
        self.assertIn("unknown key 'extra'", joined)

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "broken.toml"), "w", encoding="utf-8") as fh:
                fh.write('[[cve]]\nid = "CVE-2026-BAD"\nname = "Bad"\npattern = "(unclosed"\n')
            with self.assertRaises(CveRuleError):
                load_cve_rules(td)
            with self.assertRaises(ConfigError) as ctx:
                default_config(detect={"cve_rules_dir": td})
            self.assertTrue(any("invalid regex" in e for e in ctx.exception.errors))

    def test_missing_cve_rules_dir_raises_config_error(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            default_config(detect={"cve_rules_dir": "/nonexistent/adfs-cve-rules-dir"})
        self.assertTrue(any("cve_rules_dir" in e for e in ctx.exception.errors))

    def test_body_and_header_regex_validation_and_missing_all_three_errors(self) -> None:
        # Rule with none of pattern / body_regex / header_regex fails config validation.
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "no_regex.toml"), "w", encoding="utf-8") as fh:
                fh.write('[[cve]]\nid = "CVE-2026-400000"\nname = "No Regex Rule"\n')
            with self.assertRaises(CveRuleError):
                load_cve_rules(td)
            with self.assertRaises(ConfigError) as ctx:
                default_config(detect={"cve_rules_dir": td})
            self.assertTrue(any("body_regex" in e and "header_regex" in e for e in ctx.exception.errors))

        # Invalid body_regex / header_regex syntax or empty strings fail validation.
        _rules, errs = parse_cve_doc({
            "cve": [
                {"id": "CVE-2026-400001", "name": "Bad Body", "body_regex": "[unclosed"},
                {"id": "CVE-2026-400002", "name": "Bad Header", "header_regex": "(unclosed"},
                {"id": "CVE-2026-400003", "name": "Empty Body", "body_regex": ""},
            ]
        })
        joined = " | ".join(errs)
        self.assertIn("body_regex: invalid regex", joined)
        self.assertIn("header_regex: invalid regex", joined)
        self.assertIn("body_regex: expected a non-empty string", joined)


class TestCveMatchingAndDetector(unittest.TestCase):
    def test_raw_single_and_double_encoded_matching_and_methods_filter(self) -> None:
        table = CveRuleTable(load_bundled_cve_rules())

        # Raw + single-encoded + double-encoded NemesIIS
        for path, query in [
            ("/app/default.aspx/%22test", ""),
            ("/APP/DEFAULT.ASPX/%0atest", ""),
            ("/app/default.aspx/%e2%80%a8test", ""),
            ("/app/default.aspx/%2522test", ""),
            ("/app/default.aspx/%250atest", ""),  # 1-pass decode -> %0a
        ]:
            hits = [r.id for r in table.match(path, query, method="GET")]
            self.assertIn("CVE-2026-142748", hits, f"expected NemesIIS hit for {path}?{query}")

        # Methods filter: CVE-2026-142748 allows GET/POST, not DELETE.
        self.assertEqual(table.match("/app/default.aspx/%22test", "", method="DELETE"), [])
        self.assertEqual(
            [r.id for r in table.match("/app/default.aspx/%22test", "", method="post")],
            ["CVE-2026-142748"],
        )

        # Double-encoded web.config in query + unquote_plus
        hits_q = [r.id for r in table.match("/dl", "file=%2577eb.config+1", method="GET")]
        self.assertIn("CVE-2026-145705", hits_q)

        # IIS path/query desync cookieless shapes & encoded traversal
        for path in ("/(X(1)S(abc))/default.aspx", "/%28x%281)/a.aspx", "/%2528a%25281)/a.aspx", "/%2e%2e/a"):
            hits = [r.id for r in table.match(path, "", method="GET")]
            self.assertIn("CVE-2026-105519", hits, f"expected desync hit for {path}")

        # Benign negatives
        for path, query in [
            ("/", ""),
            ("/app/default.aspx", "id=42"),
            ("/about", ""),
            ("/api/v1/items", "q=hello+world"),
        ]:
            self.assertEqual(table.match(path, query, method="GET"), [], f"unexpected hit on {path}?{query}")

    def test_stack_tag_filtering(self) -> None:
        cfg = config_from_dict({
            "asset": [
                {"name": "iis-box", "ip": "10.0.0.1", "ports": [80], "tags": ["iis", "aspnet"]},
                {"name": "linux-box", "ip": "10.0.0.2", "ports": [80], "tags": ["nginx", "python"]},
                {"name": "unknown-box", "ip": "10.0.0.3", "ports": [80]},  # no tags -> applies
            ]
        })
        det = CveDetector(cfg, UATable(), kev=KevCache(loaded=False, path=""))

        # Disjoint tags -> skipped
        ev_linux = _ev(100.0, "/app/default.aspx/%22x", asset="linux-box")
        self.assertEqual(det.observe(ev_linux), [])
        self.assertEqual(ev_linux.cve, "")

        # Matching tags -> fires
        ev_iis = _ev(101.0, "/app/default.aspx/%22x", asset="iis-box")
        f_iis = det.observe(ev_iis)
        self.assertEqual(len(f_iis), 1)
        self.assertEqual(f_iis[0].features["cve"], "CVE-2026-142748")
        self.assertEqual(ev_iis.cve, "CVE-2026-142748")

        # Empty asset tags -> applies (unknown stack)
        ev_unk = _ev(102.0, "/app/default.aspx/%22x", asset="unknown-box")
        f_unk = det.observe(ev_unk)
        self.assertEqual(len(f_unk), 1)
        self.assertEqual(f_unk[0].features["cve"], "CVE-2026-142748")

    def test_severity_with_and_without_kev_cache_and_finding_schema(self) -> None:
        cfg = default_config()
        # CVE-2026-105519 has no explicit severity and kev=false -> medium without KEV, high with KEV.
        det_no_kev = CveDetector(cfg, UATable(), kev=KevCache(loaded=False, path=""))
        ev1 = _ev(100.0, "/(S(abc))/default.aspx", query="token=SuperSecretTok123")
        f_no = det_no_kev.observe(ev1)
        self.assertEqual(len(f_no), 1)
        f = f_no[0]
        self.assertEqual(f.category, "attack-attempt")
        self.assertEqual(f.severity, "medium")
        self.assertEqual(f.basis, "measured")
        self.assertEqual(f.key, "cve|app|203.0.113.50|CVE-2026-105519")
        self.assertEqual(
            f.detections,
            [{"rule": "adfs:cve:CVE-2026-105519", "msg": "IIS path/query desync \u2014 CVE-2026-105519", "count": 1}],
        )
        self.assertEqual(f.features["cve"], "CVE-2026-105519")
        self.assertEqual(f.features["name"], "IIS path/query desync")
        self.assertFalse(f.features["kev"])
        self.assertEqual(f.features["stacks"], ["iis", "aspnet"])
        self.assertIn("pattern", f.features)
        self.assertIn("CVE-2026-105519", f.recommended[0])
        self.assertNotIn("SuperSecretTok123", f.evidence[0]["path"])

        # With KEV cache containing CVE-2026-105519 -> elevated to high!
        kev = KevCache(
            loaded=True,
            path="/tmp/kev.json",
            cves={"CVE-2026-105519": {"id": "CVE-2026-105519", "vendor": "Microsoft", "product": "IIS"}},
        )
        det_kev = CveDetector(cfg, UATable(), kev=kev)
        f_yes = det_kev.observe(_ev(100.0, "/(S(abc))/default.aspx"))
        self.assertEqual(len(f_yes), 1)
        self.assertEqual(f_yes[0].severity, "high")
        self.assertTrue(f_yes[0].features["kev"])

        # Explicit severity wins over KEV default, and kev=true without severity emits high.
        custom_rules, errs = parse_cve_doc({
            "cve": [
                {"id": "CVE-2026-300001", "name": "Explicit Low", "severity": "low", "kev": True, "pattern": "/low-hit"},
                {"id": "CVE-2026-300002", "name": "Kev Flag High", "kev": True, "pattern": "/kev-hit"},
            ]
        })
        self.assertEqual(errs, [])
        det_custom = CveDetector(cfg, UATable(), rules=custom_rules, kev=KevCache(loaded=False, path=""))
        self.assertEqual(det_custom.observe(_ev(101.0, "/low-hit"))[0].severity, "low")
        self.assertEqual(det_custom.observe(_ev(102.0, "/kev-hit"))[0].severity, "high")

        # Non-Event records are ignored.
        self.assertEqual(det_kev.observe(LivenessEvent(ts=105.0)), [])
        self.assertEqual(
            det_kev.observe(AlertEvent(ts=106.0, asset="app", src="1.2.3.4", entity="1.2.3.4",
                                       signature="x", signature_id=1, path="/web.config")),
            [],
        )

    def test_cooldown_reemit_and_checkpoint_roundtrip(self) -> None:
        det = CveDetector(default_config(), UATable(), kev=KevCache(loaded=False, path=""))

        ev1 = _ev(100.0, "/app/default.aspx/%22a")
        self.assertEqual(len(det.observe(ev1)), 1)
        self.assertEqual(ev1.cve, "CVE-2026-142748")

        # Within 30s -> finding suppressed, but event annotation STILL set for campaign.
        ev2 = _ev(115.0, "/app/default.aspx/%22b")
        self.assertEqual(det.observe(ev2), [])
        self.assertEqual(ev2.cve, "CVE-2026-142748")

        # Snapshot/restore preserves cooldown and attempts.
        snap = det.snapshot()
        det2 = CveDetector(default_config(), UATable(), kev=KevCache(loaded=False, path=""))
        det2.restore(snap)
        self.assertEqual(det2.observe(_ev(125.0, "/app/default.aspx/%22c")), [])

        # After 30s -> re-emits.
        self.assertEqual(len(det2.observe(_ev(131.0, "/app/default.aspx/%22d"))), 1)
        det2.prune(300.0)
        self.assertEqual(len(det2.observe(_ev(301.0, "/app/default.aspx/%22e"))), 1)

    def test_corroboration_vuln_confirmed_positives_and_negatives(self) -> None:
        cfg = default_config()
        det = CveDetector(cfg, UATable(), kev=KevCache(loaded=False, path=""))

        # Negative: plain 200 with big bytes and NO prior attempt -> no finding.
        self.assertEqual(det.observe(_ev(50.0, "/about", status=200, nbytes=5000)), [])

        # Step 1: web.config probe returning 404 -> attack-attempt only.
        f1 = det.observe(_ev(100.0, "/web.config", status=404, nbytes=162))
        self.assertEqual([f.category for f in f1], ["attack-attempt"])

        # Negative: plain 200 on an UNRELATED page within window -> must NOT confirm!
        self.assertEqual(det.observe(_ev(105.0, "/about", status=200, nbytes=5000)), [])
        self.assertEqual(det.observe(_ev(106.0, "/", status=200, nbytes=5000)), [])

        # Negative: matching request with bytes < min_bytes (200) -> must NOT confirm!
        self.assertEqual(det.observe(_ev(107.0, "/web.config", status=200, nbytes=50)), [])

        # Negative: matching request with wrong status (403) -> must NOT confirm!
        self.assertEqual(det.observe(_ev(108.0, "/web.config", status=403, nbytes=2000)), [])

        # Positive: follow-up web~1.con returning 200 with >= 200 bytes within window -> vuln-confirmed!
        f2 = det.observe(_ev(112.0, "/web~1.con", status=200, nbytes=1840))
        self.assertEqual([f.category for f in f2], ["vuln-confirmed"])
        vc = f2[0]
        self.assertEqual(vc.severity, "high")
        self.assertEqual(vc.basis, "inferred")
        self.assertEqual(vc.key, "cve-confirmed|app|203.0.113.50|CVE-2026-145705")
        self.assertEqual(vc.features["cve"], "CVE-2026-145705")
        self.assertEqual(vc.features["status"], 200)
        self.assertEqual(vc.features["bytes"], 1840)
        self.assertEqual(len(vc.evidence), 2)

        # Negative: different entity hitting related path does NOT inherit entity A's attempt.
        rules, errs = parse_cve_doc({
            "cve": [{
                "id": "CVE-2026-777777",
                "name": "Test Related Path CVE",
                "pattern": r"(?i)\.aspx/.*%22",
                "success": {"statuses": [200], "min_bytes": 500, "window_s": 30},
            }]
        })
        self.assertEqual(errs, [])
        det_rel = CveDetector(cfg, UATable(), rules=rules, kev=KevCache(loaded=False, path=""))
        f_att = det_rel.observe(_ev(200.0, "/app/page.aspx/%22x", status=500, nbytes=100, src="203.0.113.10"))
        self.assertEqual([f.category for f in f_att], ["attack-attempt"])

        # Different entity -> does NOT confirm!
        self.assertEqual(
            det_rel.observe(_ev(205.0, "/app/page.aspx", status=200, nbytes=2000, src="203.0.113.99")),
            [],
        )
        # Same entity, unrelated path -> does NOT confirm!
        self.assertEqual(
            det_rel.observe(_ev(206.0, "/other/home.html", status=200, nbytes=2000, src="203.0.113.10")),
            [],
        )
        # Same entity, related path, AFTER window (30s) expires -> does NOT confirm!
        self.assertEqual(
            det_rel.observe(_ev(235.0, "/app/page.aspx", status=200, nbytes=2000, src="203.0.113.10")),
            [],
        )
        # Fresh attempt + related path WITHIN window -> confirms!
        det_rel.observe(_ev(300.0, "/app/page.aspx/%22y", status=500, nbytes=100, src="203.0.113.10"))
        f_ok = det_rel.observe(_ev(310.0, "/app/page.aspx", status=200, nbytes=2000, src="203.0.113.10"))
        self.assertEqual([f.category for f in f_ok], ["vuln-confirmed"])

        # Single-request immediate leak (200 + big bytes) -> both attack-attempt and vuln-confirmed.
        det_single = CveDetector(cfg, UATable(), kev=KevCache(loaded=False, path=""))
        f_both = det_single.observe(_ev(400.0, "/web.config", status=200, nbytes=2048, src="203.0.113.88"))
        self.assertEqual([f.category for f in f_both], ["attack-attempt", "vuln-confirmed"])

    def test_body_regex_and_header_regex_matching_and_features(self) -> None:
        rules, errs = parse_cve_doc({
            "cve": [
                {
                    "id": "CVE-2026-500001",
                    "name": "Body-Only Deserialization",
                    "body_regex": r'"__type__"\s*:\s*"System\.Diagnostics',
                },
                {
                    "id": "CVE-2026-500002",
                    "name": "Header-Only Probe",
                    "header_regex": r"^x-test:\s*evil-token\b",
                },
                {
                    "id": "CVE-2026-500003",
                    "name": "Multi-Surface Rule",
                    "pattern": r"/vuln/multi",
                    "body_regex": r"multi_body_sig",
                    "header_regex": r"^x-multi:\s*trigger",
                },
            ]
        })
        self.assertEqual(errs, [])
        det = CveDetector(default_config(), UATable(), rules=rules, kev=KevCache(loaded=False, path=""))

        # Body-only rule must NOT match via path or query.
        self.assertEqual(
            det.observe(_ev(100.0, '/"__type__":"System.Diagnostics', query='x="__type__":"System.Diagnostics')),
            [],
        )
        # Body-only rule matches via ev.body (case-insensitive) and annotates ev.cve + matched="body".
        ev_body = _ev(101.0, "/api/rpc", method="POST", body='{"__TYPE__": "system.diagnostics.Process"}')
        f_body = det.observe(ev_body)
        self.assertEqual(len(f_body), 1)
        self.assertEqual(ev_body.cve, "CVE-2026-500001")
        self.assertEqual(f_body[0].features["cve"], "CVE-2026-500001")
        self.assertEqual(f_body[0].features["matched"], "body")
        self.assertIn("body_regex", f_body[0].features)
        self.assertNotIn("pattern", f_body[0].features)

        # Header-only rule must NOT match without matching header.
        self.assertEqual(det.observe(_ev(102.0, "/x-test: evil-token", headers={"x-other": "evil-token"})), [])
        # Header-only rule matches "x-test: ..." case-insensitively and sets matched="header".
        ev_hdr = _ev(103.0, "/home", headers={"X-Test": "EVIL-TOKEN-123"})
        f_hdr = det.observe(ev_hdr)
        self.assertEqual(len(f_hdr), 1)
        self.assertEqual(ev_hdr.cve, "CVE-2026-500002")
        self.assertEqual(f_hdr[0].features["cve"], "CVE-2026-500002")
        self.assertEqual(f_hdr[0].features["matched"], "header")
        self.assertIn("header_regex", f_hdr[0].features)

        # Multi-surface rule matches via any of pattern / body_regex / header_regex.
        f_uri = det.observe(_ev(104.0, "/vuln/multi", src="203.0.113.61"))
        self.assertEqual(f_uri[0].features["matched"], "uri")
        f_mb = det.observe(_ev(105.0, "/normal", body="has multi_body_sig here", src="203.0.113.62"))
        self.assertEqual(f_mb[0].features["matched"], "body")
        f_mh = det.observe(_ev(106.0, "/normal", headers={"x-multi": "trigger"}, src="203.0.113.63"))
        self.assertEqual(f_mh[0].features["matched"], "header")


class TestCveCampaignStage(unittest.TestCase):
    def test_cve_hit_plus_second_stage_fires_campaign_with_probe_cve_stage(self) -> None:
        cfg = config_from_dict({
            "asset": [{"name": "app", "ip": "10.0.0.10", "ports": [80], "tags": ["iis", "aspnet"]}],
            "policy": {"kill_switch_file": ""},
        })
        eng = Engine(cfg)
        alerts = []

        # Ep 1 (t=100): curl recon + 10x 404 enum sweep (1 revealed 200 -> /app)
        alerts.extend(eng.process_event(_ev(100.0, "/app", status=200, ua="curl/8.5.0"), replay=True))
        for i in range(1, 10):
            alerts.extend(
                eng.process_event(_ev(100.0 + i * 0.2, f"/dir/{i}", status=404, ua="curl/8.5.0"), replay=True)
            )
        # Ep 2 (t=120): ffuf pivots onto /app/default.aspx with NemesIIS CVE probe -> probe:cve + adaptation
        alerts.extend(
            eng.process_event(
                _ev(120.0, "/app/default.aspx/%22payload", status=500, ua="Fuzz Faster U Fool v2.1"),
                replay=True,
            )
        )
        # Ep 3 (t=140): nuclei follows up on /app/default.aspx with double-encoded probe -> multi-tool campaign!
        alerts.extend(
            eng.process_event(
                _ev(140.0, "/app/default.aspx/%2522payload2", status=500, ua="Nuclei/3.1"),
                replay=True,
            )
        )

        campaigns = [a for a in alerts if a["category"] == "campaign"]
        self.assertGreaterEqual(len(campaigns), 1)
        camp = campaigns[0]
        self.assertEqual(camp["severity"], "high")
        self.assertIn("probe:cve", camp["features"]["stages"])
        self.assertIn("enum", camp["features"]["stages"])

    def test_disjoint_tags_skip_cve_and_do_not_add_probe_cve_stage(self) -> None:
        cfg = config_from_dict({
            "asset": [{"name": "app", "ip": "10.0.0.10", "ports": [80], "tags": ["nginx", "go"]}],
            "policy": {"kill_switch_file": ""},
        })
        eng = Engine(cfg)
        ev = _ev(100.0, "/app/default.aspx/%22payload", status=404, ua="curl/8.5.0")
        alerts = eng.process_event(ev, replay=True)
        self.assertEqual(alerts, [])
        self.assertEqual(ev.cve, "")


class TestKevSyncAndCLI(unittest.TestCase):
    def test_kev_sync_with_fixture_no_network_and_over_200_entries(self) -> None:
        vulns = [
            {
                "cveID": "CVE-2026-105519",
                "vendorProject": "Microsoft",
                "product": "IIS",
                "dateAdded": "2026-12-09",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2026-105519",  # duplicate -> deduplicated
                "vendorProject": "Microsoft",
                "product": "IIS",
                "dateAdded": "2026-12-09",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ]
        # Add 250 more entries to verify no 200-item truncation occurs.
        for i in range(250):
            vulns.append({
                "cveID": f"CVE-2025-{10000 + i}",
                "vendorProject": "Vendor",
                "product": f"Prod-{i}",
                "dateAdded": "2025-05-01",
                "knownRansomwareCampaignUse": "Known" if i % 2 == 0 else "Unknown",
            })
        payload = json.dumps({"title": "CISA KEV", "vulnerabilities": vulns}).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "state", "kev.json")
            seen_urls: list[str] = []

            def fake_fetch(url: str) -> bytes:
                seen_urls.append(url)
                return payload

            res = sync_kev(out_path, fetcher=fake_fetch, fetched_utc="2026-12-16T00:00:00Z")
            self.assertEqual(len(seen_urls), 1)
            self.assertEqual(res["count"], 251)
            self.assertTrue(os.path.exists(out_path))

            cache = load_kev_cache(out_path)
            self.assertTrue(cache.loaded)
            self.assertEqual(cache.count, 251)
            self.assertIn("CVE-2026-105519", cache)
            self.assertIn("cve-2026-105519", cache)
            self.assertEqual(cache.cves["CVE-2026-105519"]["vendor"], "Microsoft")
            self.assertEqual(cache.cves["CVE-2026-105519"]["ransomware"], "Unknown")

    def test_kev_sync_errors_and_malformed_cache_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "kev.json")
            # Non-https URL refused without network call.
            with self.assertRaises(KevError):
                default_kev_fetch("http://example.org/kev.json")
            with self.assertRaises(KevError):
                default_kev_fetch("file:///etc/passwd")

            # Oversized payload rejected.
            with self.assertRaises(KevError):
                sync_kev(out, fetcher=lambda _u: b"x" * 1024, max_bytes=512)

            # Invalid JSON and missing vulnerabilities array rejected.
            with self.assertRaises(KevError):
                sync_kev(out, fetcher=lambda _u: b"{not json")
            with self.assertRaises(KevError):
                sync_kev(out, fetcher=lambda _u: b'{"other": []}')

            # Missing or malformed local KEV file is tolerated cleanly without stderr noise.
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                self.assertFalse(load_kev_cache(os.path.join(td, "missing.json")).loaded)
                bad = os.path.join(td, "bad.json")
                with open(bad, "w", encoding="utf-8") as fh:
                    fh.write("{corrupt")
                self.assertFalse(load_kev_cache(bad).loaded)
                with open(bad, "w", encoding="utf-8") as fh:
                    fh.write('{"cves": "not-a-list"}')
                self.assertFalse(load_kev_cache(bad).loaded)
            self.assertEqual(err_buf.getvalue(), "")

    def test_cli_kev_sync_cve_list_and_check_config(self) -> None:
        fixture = json.dumps({
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-105519",
                    "vendorProject": "Microsoft",
                    "product": "IIS",
                    "dateAdded": "2026-12-09",
                    "knownRansomwareCampaignUse": "Unknown",
                },
                {
                    "cveID": "CVE-2026-000999",
                    "vendorProject": "Other",
                    "product": "Thing",
                    "dateAdded": "2026-12-10",
                    "knownRansomwareCampaignUse": "Known",
                },
            ]
        }).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            rules_dir = os.path.join(td, "rules")
            os.makedirs(rules_dir)
            with open(os.path.join(rules_dir, "extra.toml"), "w", encoding="utf-8") as fh:
                fh.write(
                    '[[cve]]\n'
                    'id = "CVE-2026-555555"\n'
                    'name = "Local Hotfix Rule"\n'
                    'stacks = ["node"]\n'
                    'pattern = "(?i)/__hotfix__"\n'
                )
            cfg_path = os.path.join(td, "aof.toml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(
                    '[engine]\n'
                    'state_dir = "./state"\n'
                    '[detect]\n'
                    'cve_rules_dir = "./rules"\n'
                    '[[asset]]\n'
                    'name = "web"\n'
                    'ip = "10.0.0.10"\n'
                    'ports = [443]\n'
                    'tags = ["iis", "aspnet"]\n'
                )

            # Before kev sync: check-config shows kev_loaded=False, cve_rules=4.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["check-config", "-c", cfg_path])
            self.assertEqual(rc, 0)
            cc1 = json.loads(out.getvalue())
            self.assertEqual(cc1["cve_rules"], 4)
            self.assertFalse(cc1["kev_loaded"])
            self.assertEqual(cc1["assets"][0]["tags"], ["iis", "aspnet"])

            # CLI kev sync with mocked network fetcher writes state_dir/kev.json.
            out = io.StringIO()
            with mock.patch("adf_sentinel.kev.default_kev_fetch", return_value=fixture):
                with contextlib.redirect_stdout(out):
                    rc = cli_main(["kev", "sync", "-c", cfg_path])
            self.assertEqual(rc, 0)
            sync_doc = json.loads(out.getvalue())
            self.assertTrue(sync_doc["ok"])
            self.assertEqual(sync_doc["count"], 2)
            self.assertTrue(os.path.exists(os.path.join(td, "state", "kev.json")))

            # CLI kev sync fails cleanly on non-https URL (no network).
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli_main(["kev", "sync", "--url", "http://example.org/kev.json",
                               "--out", os.path.join(td, "nope.json")])
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(err.getvalue())["ok"])

            # After kev sync: check-config shows kev_loaded=True.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["check-config", "-c", cfg_path])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out.getvalue())["kev_loaded"])

            # CLI cve list -c CONFIG reflects bundled + extra rules + KEV cache elevation.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["cve", "list", "-c", cfg_path])
            self.assertEqual(rc, 0)
            listed = json.loads(out.getvalue())
            self.assertTrue(listed["ok"])
            self.assertTrue(listed["kev_loaded"])
            self.assertEqual(listed["kev_count"], 2)
            self.assertEqual(listed["kev_covered_count"], 1)
            self.assertEqual(listed["kev_not_covered_count"], 1)
            self.assertEqual(listed["rules_count"], 4)
            by_id = {r["id"]: r for r in listed["rules"]}
            self.assertTrue(by_id["CVE-2026-105519"]["kev"])
            self.assertEqual(by_id["CVE-2026-105519"]["severity"], "high")
            self.assertIn("CVE-2026-555555", by_id)

            # CLI cve list without -c works out-of-the-box with bundled rules.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["cve", "list"])
            self.assertEqual(rc, 0)
            bare = json.loads(out.getvalue())
            self.assertTrue(bare["ok"])
            self.assertGreaterEqual(bare["rules_count"], 3)


if __name__ == "__main__":
    unittest.main()
