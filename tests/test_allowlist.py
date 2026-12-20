"""Tests for time-boxed allowlist / suppression: config, matching, engine, replay, and CLI."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

from adf_sentinel.allowlist import Allowlist, AllowlistEntry, parse_expires_utc
from adf_sentinel.cli import main as cli_main
from adf_sentinel.config import ConfigError, config_from_dict, default_config, load_config, summary
from adf_sentinel.engine import Engine, run_live
from adf_sentinel.evaluation.replay import replay_files, replay_lines
from adf_sentinel.evaluation.score import score_window
from adf_sentinel.model import Event, Finding, parse_ts
from adf_sentinel.policy import DecisionLog


def _finding(
    *,
    category: str = "tool-fingerprint",
    severity: str = "low",
    key: str = "tool-fingerprint|api|10.20.0.5|nessus",
    ts: float | None = None,
    asset: str = "api",
    src: str = "10.20.0.5",
    entity: str = "10.20.0.5",
    ua: str | None = "Mozilla/5.0 (compatible; Nessus SOAP)",
    evidence: list[dict[str, object]] | None = None,
) -> Finding:
    if ts is None:
        ts = parse_ts("2026-12-15T10:00:00Z")
    if evidence is None:
        ev_list: list[dict[str, object]] = []
        if ua is not None:
            ev_list.append({"ts": "2026-12-15T10:00:00Z", "method": "GET", "path": "/", "status": 200, "ua": ua})
    else:
        ev_list = evidence
    return Finding(
        category=category,
        severity=severity,
        title="Test finding",
        basis="measured",
        key=key,
        ts=ts,
        first_ts=ts,
        count=1,
        asset=asset,
        src=src,
        entity=entity,
        detections=[{"rule": "adfs:test", "msg": "test", "count": 1}],
        evidence=ev_list,
    )


class TestAllowlistConfig(unittest.TestCase):
    def test_valid_full_entry_and_summary(self) -> None:
        raw = {
            "engine": {"allowlist_enabled": True},
            "asset": [{"name": "api", "ip": "10.0.0.10", "ports": [443]}],
            "allowlist": [
                {
                    "name": "q4-pentest",
                    "reason": "authorized Q4 pentest SEC-123",
                    "cidr": ["10.20.0.0/16", "203.0.113.7"],
                    "ua_regex": "(?i)(tenable|nessus|qualys|rapid7)",
                    "asset": "api",
                    "categories": ["recon", "tool-fingerprint", "campaign"],
                    "expires_utc": "2026-12-31T00:00:00Z",
                },
                {
                    "name": "old-scan",
                    "reason": "expired Q1 scan",
                    "cidr": ["198.51.100.0/24"],
                    "expires_utc": "2026-01-01T00:00:00Z",
                },
            ],
        }
        cfg = config_from_dict(raw)
        self.assertTrue(cfg.engine["allowlist_enabled"])
        self.assertEqual(len(cfg.allowlist), 2)
        e0 = cfg.allowlist[0]
        self.assertEqual(e0.name, "q4-pentest")
        self.assertEqual(e0.reason, "authorized Q4 pentest SEC-123")
        self.assertEqual(e0.cidr, ("10.20.0.0/16", "203.0.113.7/32"))
        self.assertEqual(e0.ua_regex, "(?i)(tenable|nessus|qualys|rapid7)")
        self.assertEqual(e0.asset, "api")
        self.assertEqual(e0.categories, ("recon", "tool-fingerprint", "campaign"))
        self.assertEqual(e0.expires_utc, "2026-12-31T00:00:00Z")

        now_mid = parse_ts("2026-06-01T00:00:00Z")
        s = summary(cfg, now=now_mid)
        self.assertTrue(s["ok"])
        self.assertEqual(len(s["allowlist"]), 2)
        self.assertEqual(
            s["allowlist"][0],
            {
                "name": "q4-pentest",
                "reason": "authorized Q4 pentest SEC-123",
                "expires_utc": "2026-12-31T00:00:00Z",
                "cidr": ["10.20.0.0/16", "203.0.113.7/32"],
                "ua_regex": "(?i)(tenable|nessus|qualys|rapid7)",
                "asset": "api",
                "categories": ["recon", "tool-fingerprint", "campaign"],
                "expired": False,
            },
        )
        self.assertTrue(s["allowlist"][1]["expired"])

    def test_missing_name_and_reason_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({"allowlist": [{"cidr": ["10.0.0.1"]}]})
        joined = " ".join(ctx.exception.errors)
        self.assertIn("name is required", joined)
        self.assertIn("reason is required", joined)

        with self.assertRaises(ConfigError) as ctx_ws:
            config_from_dict({"allowlist": [{"name": "   ", "reason": "", "cidr": ["10.0.0.1"]}]})
        joined_ws = " ".join(ctx_ws.exception.errors)
        self.assertIn("name is required", joined_ws)
        self.assertIn("reason is required", joined_ws)

    def test_requires_at_least_one_selector(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [{
                    "name": "no-selector",
                    "reason": "missing cidr and ua_regex",
                    "asset": "api",
                    "categories": ["recon"],
                }],
            })
        self.assertTrue(any("cidr" in e and "ua_regex" in e for e in ctx.exception.errors))

    def test_bad_cidr_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [{
                    "name": "bad-net",
                    "reason": "test",
                    "cidr": ["999.999.999.999", "10.0.0.0/99", "not-an-ip", 12345],
                }],
            })
        self.assertEqual(sum("invalid CIDR" in e for e in ctx.exception.errors), 4)

    def test_bad_ua_regex_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [{
                    "name": "bad-re",
                    "reason": "test",
                    "ua_regex": "(?i)(unclosed",
                }],
            })
        self.assertTrue(any("ua_regex" in e and "invalid regex" in e for e in ctx.exception.errors))

    def test_unknown_category_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [{
                    "name": "bad-cat",
                    "reason": "test",
                    "cidr": ["10.0.0.0/8"],
                    "categories": ["recon", "made-up-category"],
                }],
            })
        self.assertTrue(any("unknown category" in e and "made-up-category" in e for e in ctx.exception.errors))

    def test_duplicate_name_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [
                    {"name": "dup", "reason": "first", "cidr": ["10.0.0.1"]},
                    {"name": "dup", "reason": "second", "cidr": ["10.0.0.2"]},
                ],
            })
        self.assertTrue(any("duplicate name" in e and "dup" in e for e in ctx.exception.errors))

    def test_bad_expiry_rejected_and_valid_iso_accepted(self) -> None:
        for bad in ("not-a-date", "2026-13-40T00:00:00Z", "1700000000", "15/Dec/2026:21:30:44 +0800"):
            with self.assertRaises(ConfigError) as ctx:
                config_from_dict({
                    "allowlist": [{
                        "name": "bad-exp",
                        "reason": "test",
                        "cidr": ["10.0.0.1"],
                        "expires_utc": bad,
                    }],
                })
            self.assertTrue(any("expires_utc" in e for e in ctx.exception.errors), msg=f"failed for {bad!r}")

        # Valid ISO-8601 variants (Z, offset, fractional seconds).
        self.assertEqual(parse_expires_utc("2026-12-31T00:00:00Z"), parse_expires_utc("2026-12-31T08:00:00+08:00"))
        self.assertAlmostEqual(
            parse_expires_utc("2026-12-31T00:00:00.500Z") - parse_expires_utc("2026-12-31T00:00:00Z"),
            0.5,
            places=3,
        )

    def test_unknown_key_and_non_array_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "allowlist": [{
                    "name": "extra",
                    "reason": "test",
                    "cidr": ["10.0.0.1"],
                    "bogus_key": True,
                }],
            })
        self.assertTrue(any("unknown key" in e and "bogus_key" in e for e in ctx.exception.errors))

        with self.assertRaises(ConfigError) as ctx_tbl:
            config_from_dict({"allowlist": {"name": "table", "reason": "wrong", "cidr": ["10.0.0.1"]}})
        self.assertTrue(any("[[allowlist]]" in e for e in ctx_tbl.exception.errors))

    def test_allowlist_enabled_type_check(self) -> None:
        cfg_off = config_from_dict({"engine": {"allowlist_enabled": False}})
        self.assertFalse(cfg_off.engine["allowlist_enabled"])
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({"engine": {"allowlist_enabled": "yes"}})
        self.assertTrue(any("allowlist_enabled" in e for e in ctx.exception.errors))


class TestAllowlistMatching(unittest.TestCase):
    def test_cidr_only_ipv4_ipv6_and_mapped(self) -> None:
        al = Allowlist([
            AllowlistEntry(
                name="corp-scan",
                reason="scanner range",
                cidr=("10.20.0.0/16", "203.0.113.7", "2001:db8:abcd::/48"),
            ),
        ])
        now = parse_ts("2026-12-15T10:00:00Z")
        self.assertEqual(al.match(_finding(src="10.20.5.9"), now), "corp-scan")
        self.assertEqual(al.match(_finding(src="203.0.113.7"), now), "corp-scan")
        self.assertEqual(al.match(_finding(src="2001:db8:abcd::42", entity="2001:db8:abcd::/64"), now), "corp-scan")
        self.assertEqual(al.match(_finding(src="::ffff:10.20.1.2"), now), "corp-scan")
        self.assertIsNone(al.match(_finding(src="198.51.100.5"), now))
        self.assertIsNone(al.match(_finding(src="203.0.113.8"), now))

    def test_ua_regex_only_and_missing_evidence_ua(self) -> None:
        al = Allowlist([
            AllowlistEntry(
                name="dast-ua",
                reason="DAST scanner",
                ua_regex="(?i)(tenable|nessus|qualys|rapid7)",
            ),
        ])
        now = parse_ts("2026-12-15T10:00:00Z")
        self.assertEqual(al.match(_finding(src="198.51.100.99", ua="Tenable.io Web App Scanner/1.0"), now), "dast-ua")
        # Matches if any evidence item carries a matching UA.
        multi_ev = _finding(
            src="198.51.100.99",
            evidence=[
                {"ts": "2026-12-15T10:00:00Z", "method": "GET", "path": "/", "status": 200, "ua": "curl/8.0"},
                {"ts": "2026-12-15T10:00:01Z", "method": "GET", "path": "/a", "status": 404, "ua": "QualysGuard/3.0"},
            ],
        )
        self.assertEqual(al.match(multi_ev, now), "dast-ua")
        # Non-matching UA -> None.
        self.assertIsNone(al.match(_finding(src="198.51.100.99", ua="sqlmap/1.8"), now))
        # No evidence / empty UA / malformed evidence -> None (even for wildcard regex).
        al_any = Allowlist([AllowlistEntry(name="any-ua", reason="test", ua_regex=".*")])
        self.assertIsNone(al_any.match(_finding(evidence=[]), now))
        self.assertIsNone(al_any.match(_finding(evidence=[{"method": "GET", "path": "/", "ua": ""}]), now))
        self.assertIsNone(al_any.match(_finding(evidence=[{"method": "GET", "path": "/"}]), now))

    def test_asset_and_category_filters(self) -> None:
        al = Allowlist([
            AllowlistEntry(
                name="scoped",
                reason="api recon only",
                cidr=("10.20.0.0/16",),
                asset="api",
                categories=("recon", "tool-fingerprint"),
            ),
        ])
        now = parse_ts("2026-12-15T10:00:00Z")
        self.assertEqual(al.match(_finding(src="10.20.1.1", asset="api", category="recon"), now), "scoped")
        self.assertEqual(al.match(_finding(src="10.20.1.1", asset="api", category="tool-fingerprint"), now), "scoped")
        self.assertIsNone(al.match(_finding(src="10.20.1.1", asset="web", category="recon"), now))
        self.assertIsNone(al.match(_finding(src="10.20.1.1", asset="api", category="exploit-success"), now))

    def test_and_semantics_cidr_and_ua_regex(self) -> None:
        al = Allowlist([
            AllowlistEntry(
                name="strict-pentest",
                reason="both IP and UA required",
                cidr=("10.20.0.0/16",),
                ua_regex="(?i)nessus",
            ),
        ])
        now = parse_ts("2026-12-15T10:00:00Z")
        # Both match -> allowlisted.
        self.assertEqual(al.match(_finding(src="10.20.1.5", ua="Nessus/10.0"), now), "strict-pentest")
        # Only CIDR matches -> NOT allowlisted.
        self.assertIsNone(al.match(_finding(src="10.20.1.5", ua="sqlmap/1.8"), now))
        # Only UA matches -> NOT allowlisted.
        self.assertIsNone(al.match(_finding(src="198.51.100.5", ua="Nessus/10.0"), now))

    def test_expiry_boundary_and_allowlist_disabled(self) -> None:
        entry = AllowlistEntry(
            name="timeboxed",
            reason="expires at noon",
            cidr=("10.20.0.0/16",),
            expires_utc="2026-12-15T12:00:00Z",
        )
        al = Allowlist([entry], enabled=True)
        f = _finding(src="10.20.1.5")

        before = parse_ts("2026-12-15T11:59:59Z")
        exact = parse_ts("2026-12-15T12:00:00Z")
        after = parse_ts("2026-12-15T12:00:01Z")

        self.assertEqual(al.match(f, before), "timeboxed")
        self.assertEqual(al.match(f, exact), "timeboxed")
        self.assertIsNone(al.match(f, after))

        # Disabled allowlist skips everything even before expiry.
        al_disabled = Allowlist([entry], enabled=False)
        self.assertIsNone(al_disabled.match(f, before))

    def test_source_ip_parse_tolerance_and_entity_fallback(self) -> None:
        al = Allowlist([AllowlistEntry(name="net", reason="test", cidr=("10.20.0.0/16",))])
        now = parse_ts("2026-12-15T10:00:00Z")
        # Garbage src must not crash and must not match (even if entity were an IP).
        self.assertIsNone(al.match(_finding(src="not-an-ip", entity="10.20.0.5"), now))
        self.assertIsNone(al.match(_finding(src="999.1.2.3", entity="999.1.2.3"), now))
        self.assertIsNone(al.match(_finding(src="", entity=""), now))
        # Blank src falls back to entity IP cleanly.
        self.assertEqual(al.match(_finding(src="", entity="10.20.0.5"), now), "net")
        # Evidence is never mutated by matching.
        ev_orig = [{"ts": "2026-12-15T10:00:00Z", "method": "GET", "path": "/a", "status": 200, "ua": "Nessus"}]
        f = _finding(src="10.20.0.5", evidence=copy.deepcopy(ev_orig))
        self.assertEqual(al.match(f, now), "net")
        self.assertEqual(f.evidence, ev_orig)

    def test_compile_from_raw_dicts_and_first_match_wins(self) -> None:
        al = Allowlist([
            {"name": "first", "reason": "higher priority", "cidr": ["10.20.0.0/16"]},
            {"name": "second", "reason": "broader", "cidr": ["10.0.0.0/8"]},
        ])
        self.assertEqual(al.match(_finding(src="10.20.1.1"), parse_ts("2026-12-15T10:00:00Z")), "first")
        self.assertEqual(al.match(_finding(src="10.99.1.1"), parse_ts("2026-12-15T10:00:00Z")), "second")


class TestAllowlistEngineAndCLI(unittest.TestCase):
    def _build_mixed_lines(self) -> list[str]:
        """Allowed pentest source (10.20.1.9) + external attacker (198.51.100.77)."""
        return [
            json.dumps({
                "time_iso8601": "2026-12-15T10:00:01Z",
                "remote_addr": "10.20.1.9",
                "request_method": "GET",
                "request_uri": "/.env",
                "status": 404,
                "http_user_agent": "sqlmap/1.8 (authorized Q4 pentest)",
                "http_host": "api.local",
            }),
            json.dumps({
                "time_iso8601": "2026-12-15T10:00:02Z",
                "remote_addr": "198.51.100.77",
                "request_method": "GET",
                "request_uri": "/.env",
                "status": 404,
                "http_user_agent": "sqlmap/1.8",
                "http_host": "api.local",
            }),
        ]

    def test_engine_suppresses_audits_and_counts_without_touching_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            decisions_path = os.path.join(td, "decisions.jsonl")
            cfg = config_from_dict({
                "engine": {"state_dir": td, "allowlist_enabled": True},
                "policy": {"min_severity": "low", "max_alerts_per_hour": 2, "kill_switch_file": ""},
                "asset": [{"name": "api", "ip": "127.0.0.1", "ports": [8080]}],
                "allowlist": [
                    {
                        "name": "q4-pentest",
                        "reason": "authorized Q4 pentest SEC-123",
                        "cidr": ["10.20.0.0/16"],
                        "asset": "api",
                        "expires_utc": "2026-12-31T00:00:00Z",
                    },
                    {
                        "name": "unused-partner",
                        "reason": "partner health check",
                        "ua_regex": "(?i)partner-probe",
                    },
                ],
            })
            dlog = DecisionLog(decisions_path)
            engine = Engine(cfg, decision_log=dlog)

            # Event from allowlisted source triggers tool-fingerprint + attack-attempt -> both suppressed.
            ev_allowed = Event(
                ts=parse_ts("2026-12-15T10:00:01Z"),
                asset="api",
                src="10.20.1.9",
                entity="10.20.1.9",
                method="GET",
                path="/.env",
                status=404,
                ua="sqlmap/1.8",
                input="access:ingress",
            )
            emitted_allowed = engine.process_event(ev_allowed, replay=True)
            self.assertEqual(emitted_allowed, [])
            # Policy state must be untouched (no rate-cap consumption, no dedupe groups).
            self.assertEqual(len(engine.policy.sent), 0)
            self.assertEqual(len(engine.policy.groups), 0)

            # Event from non-allowlisted source still alerts cleanly (uses the 2-alert hourly cap).
            ev_attacker = Event(
                ts=parse_ts("2026-12-15T10:00:02Z"),
                asset="api",
                src="198.51.100.77",
                entity="198.51.100.77",
                method="GET",
                path="/.env",
                status=404,
                ua="sqlmap/1.8",
                input="access:ingress",
            )
            emitted_attacker = engine.process_event(ev_attacker, replay=True)
            self.assertEqual(len(emitted_attacker), 2)
            self.assertEqual({a["category"] for a in emitted_attacker}, {"tool-fingerprint", "attack-attempt"})
            for alert in emitted_attacker:
                self.assertEqual(alert["suppressed_before"], 0)
                self.assertEqual(alert["source"]["ip"], "198.51.100.77")

            # Verify status counters.
            st = engine.status()
            self.assertEqual(st["allowlisted"], 2)
            self.assertEqual(st["suppress"], 2)
            self.assertEqual(st["notify"], 2)
            self.assertEqual(st["findings"], 4)
            self.assertEqual(
                st["allowlist"],
                [
                    {"name": "q4-pentest", "matches": 2},
                    {"name": "unused-partner", "matches": 0},
                ],
            )

            # Verify decisions.jsonl audit trail.
            with open(decisions_path, "r", encoding="utf-8") as fh:
                records = [json.loads(ln) for ln in fh if ln.strip()]
            al_recs = [r for r in records if r.get("reason") == "allowlisted: q4-pentest"]
            self.assertEqual(len(al_recs), 2)
            for rec in al_recs:
                self.assertEqual(rec["kind"], "decision")
                self.assertEqual(rec["decision"], "suppress")
                self.assertEqual(rec["asset"], "api")
                self.assertEqual(rec["source"], "10.20.1.9")
                self.assertEqual(rec["event_utc"], "2026-12-15T10:00:01Z")
                self.assertIn(rec["category"], {"tool-fingerprint", "attack-attempt"})
                self.assertTrue(rec["key"])
                self.assertTrue(rec["severity"])

            # Verify checkpoint & restore preserves allowlist counters.
            snap = engine.checkpoint()
            engine2 = Engine(cfg)
            engine2.restore(snap)
            self.assertEqual(engine2.allowlisted, 2)
            self.assertEqual(
                engine2.status()["allowlist"],
                [
                    {"name": "q4-pentest", "matches": 2},
                    {"name": "unused-partner", "matches": 0},
                ],
            )

    def test_allowlisted_finding_does_not_create_dedupe_group(self) -> None:
        cfg = default_config(
            policy={"min_severity": "low", "kill_switch_file": ""},
            allowlist=[{
                "name": "ua-only",
                "reason": "scanner UA",
                "ua_regex": "(?i)tenable",
            }],
        )
        engine = Engine(cfg)
        shared_key = "recon|app|198.51.100.5"
        f_sup = _finding(
            category="recon",
            severity="medium",
            key=shared_key,
            asset="app",
            src="198.51.100.5",
            entity="198.51.100.5",
            ua="Tenable Scanner",
        )
        f_real = _finding(
            category="recon",
            severity="medium",
            key=shared_key,
            ts=parse_ts("2026-12-15T10:00:10Z"),
            asset="app",
            src="198.51.100.5",
            entity="198.51.100.5",
            ua="Mozilla/5.0",
        )
        self.assertIsNone(engine._handle_finding(f_sup, replay=True, wall_now=None))
        self.assertEqual(len(engine.policy.groups), 0)
        alert = engine._handle_finding(f_real, replay=True, wall_now=None)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert["type"], "new")
        self.assertEqual(alert["count"], 1)

    def test_status_omits_allowlist_list_when_none_configured(self) -> None:
        cfg = default_config(policy={"kill_switch_file": ""})
        engine = Engine(cfg)
        st = engine.status()
        self.assertEqual(st["allowlisted"], 0)
        self.assertNotIn("allowlist", st)

    def test_replay_and_run_live_and_cli_allowlist_list(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "access.jsonl")
            alerts_path = os.path.join(td, "alerts.jsonl")
            cfg_path = os.path.join(td, "aof.toml")
            lines = self._build_mixed_lines()
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(
                    '[engine]\n'
                    'state_dir = "./state"\n'
                    'start_at = "begin"\n'
                    'allowlist_enabled = true\n'
                    '[policy]\n'
                    'min_severity = "low"\n'
                    'kill_switch_file = ""\n'
                    '[[asset]]\n'
                    'name = "api"\n'
                    'ip = "127.0.0.1"\n'
                    'ports = [8080]\n'
                    '[[access_log]]\n'
                    'name = "ingress"\n'
                    f'path = "{log_path}"\n'
                    'format = "nginx-json"\n'
                    'asset = "api"\n'
                    '[[notify]]\n'
                    'name = "audit"\n'
                    'type = "file"\n'
                    'enabled = true\n'
                    f'path = "{alerts_path}"\n'
                    'min_severity = "low"\n'
                    '[[allowlist]]\n'
                    'name = "q4-pentest"\n'
                    'reason = "authorized Q4 pentest SEC-123"\n'
                    'cidr = ["10.20.0.0/16"]\n'
                    'asset = "api"\n'
                    'expires_utc = "2026-12-31T00:00:00Z"\n'
                )

            cfg = load_config(cfg_path)
            res = replay_lines(cfg, lines, notify=False)
            self.assertEqual(res.allowlisted, 2)
            self.assertEqual(len(res.alerts), 2)
            self.assertTrue(all(a["source"]["ip"] == "198.51.100.77" for a in res.alerts))
            rs = res.summary()
            self.assertEqual(rs["allowlisted"], 2)
            self.assertEqual(rs["allowlist"], [{"name": "q4-pentest", "matches": 2}])

            # Replay with notify writes deterministic event-time alerts + decisions.jsonl; score reads both.
            rep_notified = replay_files(cfg, [log_path], notify=True)
            self.assertEqual(rep_notified.allowlisted, 2)
            self.assertEqual(len(rep_notified.alerts), 2)
            report = score_window(cfg, "2026-12-15T09:59:00Z", "2026-12-15T10:05:00Z", alerts_path=alerts_path)
            self.assertEqual(report["total_alerts"], 2)
            self.assertEqual(report["suppressed_by_reason"].get("allowlisted: q4-pentest"), 2)

            # Live run --once writes status.json + decisions.jsonl + alerts.jsonl.
            live_status = run_live(cfg, once=True)
            self.assertEqual(live_status["allowlisted"], 2)
            self.assertEqual(live_status["allowlist"], [{"name": "q4-pentest", "matches": 2}])
            with open(os.path.join(td, "state", "status.json"), "r", encoding="utf-8") as fh:
                disk_status = json.load(fh)
            self.assertEqual(disk_status["allowlisted"], 2)
            self.assertEqual(disk_status["allowlist"], [{"name": "q4-pentest", "matches": 2}])

            # CLI: check-config includes allowlist summary.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["check-config", "-c", cfg_path])
            self.assertEqual(rc, 0)
            cc = json.loads(out.getvalue())
            self.assertEqual(len(cc["allowlist"]), 1)
            self.assertEqual(cc["allowlist"][0]["name"], "q4-pentest")
            self.assertIn("expired", cc["allowlist"][0])

            # CLI: allowlist list prints static JSON view with matches=0.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["allowlist", "list", "-c", cfg_path])
            self.assertEqual(rc, 0)
            al_out = json.loads(out.getvalue())
            self.assertTrue(al_out["ok"])
            self.assertTrue(al_out["allowlist_enabled"])
            self.assertEqual(al_out["count"], 1)
            self.assertEqual(al_out["entries"][0]["name"], "q4-pentest")
            self.assertEqual(al_out["entries"][0]["matches"], 0)
            self.assertIn("expired", al_out["entries"][0])

            # CLI: allowlist list exits 2 on invalid config.
            bad_cfg = os.path.join(td, "bad.toml")
            with open(bad_cfg, "w", encoding="utf-8") as fh:
                fh.write('[[allowlist]]\nname = "bad"\nreason = "no selector"\n')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(["allowlist", "list", "-c", bad_cfg])
            self.assertEqual(rc, 2)
            self.assertFalse(json.loads(out.getvalue())["ok"])

    def test_allowlist_disabled_in_engine_allows_all_alerts(self) -> None:
        cfg = config_from_dict({
            "engine": {"allowlist_enabled": False},
            "policy": {"min_severity": "low", "kill_switch_file": ""},
            "asset": [{"name": "api", "ip": "127.0.0.1", "ports": [8080]}],
            "access_log": [{"name": "ingress", "path": "x", "format": "nginx-json", "asset": "api"}],
            "allowlist": [{
                "name": "q4-pentest",
                "reason": "authorized",
                "cidr": ["10.20.0.0/16"],
            }],
        })
        res = replay_lines(cfg, self._build_mixed_lines(), notify=False)
        self.assertEqual(res.allowlisted, 0)
        self.assertEqual(len(res.alerts), 4)
        self.assertEqual(res.allowlist, [{"name": "q4-pentest", "matches": 0}])

    def test_expired_entry_stops_suppressing_after_expiry_in_replay(self) -> None:
        cfg = config_from_dict({
            "policy": {"min_severity": "low", "kill_switch_file": ""},
            "asset": [{"name": "api", "ip": "127.0.0.1", "ports": [8080]}],
            "access_log": [{"name": "ingress", "path": "x", "format": "nginx-json", "asset": "api"}],
            "allowlist": [{
                "name": "short-window",
                "reason": "10s maintenance window",
                "cidr": ["10.20.0.0/16"],
                "expires_utc": "2026-12-15T10:00:05Z",
            }],
        })
        lines = [
            json.dumps({
                "time_iso8601": "2026-12-15T10:00:01Z",
                "remote_addr": "10.20.1.9",
                "request_method": "GET",
                "request_uri": "/.env",
                "status": 404,
                "http_user_agent": "Mozilla/5.0",
                "http_host": "api.local",
            }),
            json.dumps({
                "time_iso8601": "2026-12-15T10:01:00Z",
                "remote_addr": "10.20.1.9",
                "request_method": "GET",
                "request_uri": "/.env",
                "status": 404,
                "http_user_agent": "Mozilla/5.0",
                "http_host": "api.local",
            }),
        ]
        res = replay_lines(cfg, lines, notify=False)
        self.assertEqual(res.allowlisted, 1)
        self.assertEqual(len(res.alerts), 1)
        self.assertEqual(res.alerts[0]["last_utc"], "2026-12-15T10:01:00Z")
        self.assertEqual(res.allowlist, [{"name": "short-window", "matches": 1}])


if __name__ == "__main__":
    unittest.main()
