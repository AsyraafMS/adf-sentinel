"""Tests for configuration loading, ${ENV} expansion, validation and check-config summary."""

from __future__ import annotations

import os
import tempfile
import unittest

from adf_sentinel.config import ConfigError, config_from_dict, load_config, summary


class TestConfig(unittest.TestCase):
    def test_valid_full_config(self) -> None:
        raw = {
            "engine": {"state_dir": "./st", "start_at": "begin", "heartbeat_s": 60},
            "policy": {"min_severity": "low", "allowed_actions": ["notify"]},
            "detect": {"recon_min_requests": 30, "recon_min_paths": 20},
            "sensor": {"trusted_proxies": ["10.0.0.0/8"]},
            "asset": [{"name": "web", "ip": "10.0.0.10", "ports": [80, 443]}],
            "access_log": [{
                "name": "ingress",
                "path": "/tmp/access.json",
                "format": "nginx-json",
                "asset": "web",
                "hosts": {"app.example.org": "web", "*.example.org": "web"},
            }],
            "notify": [
                {"name": "audit", "type": "file", "enabled": True, "path": "./alerts.jsonl", "min_severity": "low"},
                {"name": "disabled-slack", "type": "slack", "enabled": False, "url": "${MISSING_SLACK_URL}"},
            ],
        }
        cfg = config_from_dict(raw, base_dir="/tmp/work")
        self.assertEqual(cfg.state_dir, "/tmp/work/st")
        self.assertEqual(cfg.heartbeat_s, 60.0)
        self.assertEqual(len(cfg.assets), 1)
        self.assertEqual(cfg.notify[0].local, True)
        self.assertEqual(cfg.notify[1].local, False)
        self.assertIn("MISSING_SLACK_URL", cfg.notify[1].unresolved)
        s = summary(cfg)
        self.assertTrue(s["ok"])
        self.assertIn("MISSING_SLACK_URL", s["placeholders"]["unresolved"])

    def test_unknown_top_level_and_section_keys_rejected(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({"bogus": {}, "engine": {"nope": 1}})
        joined = " ".join(ctx.exception.errors)
        self.assertIn("bogus", joined)
        self.assertIn("nope", joined)

    def test_unknown_asset_reference_rejected(self) -> None:
        raw = {
            "asset": [{"name": "real"}],
            "access_log": [{
                "name": "a", "path": "/tmp/x", "asset": "missing",
                "hosts": {"foo.test": "also-missing"},
            }],
        }
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict(raw)
        joined = " ".join(ctx.exception.errors)
        self.assertIn("missing", joined)
        self.assertIn("also-missing", joined)

    def test_invalid_min_severity_and_disallowed_action(self) -> None:
        raw = {"policy": {"min_severity": "urgent", "allowed_actions": ["notify", "block"]}}
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict(raw)
        joined = " ".join(ctx.exception.errors)
        self.assertIn("min_severity", joined)
        self.assertIn("allowed_actions", joined)

    def test_env_placeholder_resolution_and_enabled_channel_error(self) -> None:
        os.environ["ADFS_TEST_WEBHOOK_URL"] = "https://hooks.example.org/test"
        os.environ["ADFS_TEST_SECRET"] = "s3cr3t"
        try:
            cfg = config_from_dict({
                "notify": [{
                    "name": "wh", "type": "webhook", "enabled": True,
                    "url": "${ADFS_TEST_WEBHOOK_URL}", "secret": "${ADFS_TEST_SECRET}",
                }],
            })
            self.assertEqual(cfg.notify[0].url, "https://hooks.example.org/test")
            self.assertEqual(cfg.notify[0].secret, "s3cr3t")
            s = summary(cfg)
            self.assertEqual(s["channels"][0]["secret"], "set")
            self.assertIn("ADFS_TEST_WEBHOOK_URL", s["placeholders"]["resolved"])
        finally:
            os.environ.pop("ADFS_TEST_WEBHOOK_URL", None)
            os.environ.pop("ADFS_TEST_SECRET", None)

        # Unresolved placeholder in enabled channel must fail.
        os.environ.pop("ADFS_UNSET_VAR", None)
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "notify": [{
                    "name": "wh", "type": "webhook", "enabled": True,
                    "url": "${ADFS_UNSET_VAR}",
                }],
            })
        self.assertTrue(any("ADFS_UNSET_VAR" in e for e in ctx.exception.errors))

    def test_webhook_requires_https_when_enabled(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "notify": [{"name": "wh", "type": "webhook", "enabled": True, "url": "http://example.org/hook"}],
            })
        self.assertTrue(any("https://" in e for e in ctx.exception.errors))

    def test_sensor_heartbeat_alias_and_toml_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "aof.toml")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(
                    '[sensor]\nheartbeat_s = 120\ntrusted_proxies = ["10.0.0.0/8"]\n'
                    '[[asset]]\nname = "app"\nip = "127.0.0.1"\nports = [8080]\n'
                )
            cfg = load_config(p)
            self.assertEqual(cfg.heartbeat_s, 120.0)
            self.assertEqual(cfg.sensor["trusted_proxies"], ["10.0.0.0/8"])

    def test_campaign_v02_detect_defaults_and_validation(self) -> None:
        cfg = config_from_dict({})
        self.assertEqual(cfg.detect["campaign_min_stages"], 2)
        self.assertEqual(cfg.detect["campaign_min_confidence"], 0.65)
        self.assertEqual(cfg.detect["campaign_stage_enum_paths"], 10)
        self.assertEqual(cfg.detect["campaign_enum_4xx_ratio"], 0.5)

        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "detect": {
                    "campaign_min_stages": 0,
                    "campaign_min_confidence": 1.5,
                    "campaign_stage_enum_paths": 0,
                    "campaign_enum_4xx_ratio": 1.2,
                },
            })
        joined = " ".join(ctx.exception.errors)
        self.assertIn("campaign_min_stages", joined)
        self.assertIn("campaign_min_confidence", joined)
        self.assertIn("campaign_stage_enum_paths", joined)
        self.assertIn("campaign_enum_4xx_ratio", joined)

        with self.assertRaises(ConfigError) as ctx_neg:
            config_from_dict({"detect": {"campaign_enum_4xx_ratio": -0.1}})
        self.assertTrue(any("campaign_enum_4xx_ratio" in e for e in ctx_neg.exception.errors))

        cfg_bounds = config_from_dict({
            "detect": {"campaign_min_stages": 5, "campaign_enum_4xx_ratio": 0.0},
        })
        self.assertEqual(cfg_bounds.detect["campaign_min_stages"], 5)
        self.assertEqual(cfg_bounds.detect["campaign_enum_4xx_ratio"], 0.0)
        cfg_one = config_from_dict({"detect": {"campaign_enum_4xx_ratio": 1.0}})
        self.assertEqual(cfg_one.detect["campaign_enum_4xx_ratio"], 1.0)

    def test_campaign_metronome_defaults_and_validation(self) -> None:
        cfg = config_from_dict({})
        self.assertEqual(cfg.detect["campaign_metronome_cv"], 0.15)
        self.assertEqual(cfg.detect["campaign_metronome_penalty"], 0.25)

        cfg_ok = config_from_dict({
            "detect": {
                "campaign_metronome_cv": 1.0,
                "campaign_metronome_penalty": 0.5,
            },
        })
        self.assertEqual(cfg_ok.detect["campaign_metronome_cv"], 1.0)
        self.assertEqual(cfg_ok.detect["campaign_metronome_penalty"], 0.5)

        cfg_one = config_from_dict({"detect": {"campaign_metronome_penalty": 1.0}})
        self.assertEqual(cfg_one.detect["campaign_metronome_penalty"], 1.0)

        for bad_val in (0, 0.0, -0.1, 1.01, 2.0, True, "0.15"):
            for key in ("campaign_metronome_cv", "campaign_metronome_penalty"):
                with self.subTest(key=key, value=bad_val):
                    with self.assertRaises(ConfigError) as ctx:
                        config_from_dict({"detect": {key: bad_val}})
                    self.assertTrue(any(key in e for e in ctx.exception.errors))

    def test_asset_tags_and_cve_config_keys(self) -> None:
        cfg = config_from_dict({
            "asset": [{"name": "iis", "ip": "10.0.0.5", "ports": [80], "tags": ["iis", "aspnet", "iis"]}],
        })
        self.assertEqual(cfg.assets[0].tags, ["iis", "aspnet"])
        self.assertEqual(cfg.detect["cve_rules_dir"], "")
        self.assertEqual(cfg.detect["cve_kev_path"], "")
        s = summary(cfg)
        self.assertGreaterEqual(s["cve_rules"], 3)
        self.assertIn("kev_loaded", s)
        self.assertEqual(s["assets"][0]["tags"], ["iis", "aspnet"])

        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({"asset": [{"name": "bad", "tags": ["UPPER", "has space", ""]}]})
        self.assertTrue(any("tags" in e for e in ctx.exception.errors))

    def test_brandwatch_config_defaults_validation_and_summary(self) -> None:
        # Missing [brandwatch] section is valid and leaves feature unconfigured.
        cfg_default = config_from_dict({})
        self.assertEqual(cfg_default.brandwatch["domains"], [])
        self.assertEqual(cfg_default.brandwatch["max_candidates"], 500)
        self.assertEqual(cfg_default.brandwatch["timeout_s"], 5.0)
        self.assertEqual(cfg_default.brandwatch["http_max_bytes"], 200_000)
        s_def = summary(cfg_default)
        self.assertEqual(s_def["brandwatch_domains"], 0)
        self.assertEqual(s_def["brandwatch_candidates_cap"], 500)

        # Valid [brandwatch] normalises domains/keywords/tlds and resolves state_file.
        cfg = config_from_dict(
            {
                "brandwatch": {
                    "domains": ["AsyraafMS.COM", "asyraafms.com", "Example.Org."],
                    "keywords": ["Login", "SECURE", "login"],
                    "tlds": [".COM", "MY", "co.uk"],
                    "max_candidates": 250,
                    "state_file": "./bw-state.json",
                    "timeout_s": 3,
                    "http_max_bytes": 150000,
                }
            },
            base_dir="/tmp/work",
        )
        self.assertEqual(cfg.brandwatch["domains"], ["asyraafms.com", "example.org"])
        self.assertEqual(cfg.brandwatch["keywords"], ["login", "secure"])
        self.assertEqual(cfg.brandwatch["tlds"], ["com", "my", "co.uk"])
        self.assertEqual(cfg.brandwatch["max_candidates"], 250)
        self.assertEqual(cfg.brandwatch["state_file"], "/tmp/work/bw-state.json")
        self.assertEqual(cfg.brandwatch["timeout_s"], 3.0)
        s = summary(cfg)
        self.assertEqual(s["brandwatch_domains"], 2)
        self.assertEqual(s["brandwatch_candidates_cap"], 250)

        # Invalid brandwatch values rejected cleanly.
        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "brandwatch": {
                    "domains": ["localhost", "bad domain.com", "1.2.3.4"],
                    "keywords": ["", "has space"],
                    "tlds": ["", "123"],
                    "max_candidates": 9999,
                    "timeout_s": 0,
                    "http_max_bytes": 0,
                }
            })
        joined = " ".join(ctx.exception.errors)
        self.assertIn("brandwatch.domains", joined)
        self.assertIn("brandwatch.keywords", joined)
        self.assertIn("brandwatch.tlds", joined)
        self.assertIn("brandwatch.max_candidates", joined)
        self.assertIn("brandwatch.timeout_s", joined)
        self.assertIn("brandwatch.http_max_bytes", joined)

    def test_access_log_body_and_headers_field_mappings_accepted(self) -> None:
        cfg = config_from_dict({
            "asset": [{"name": "api"}],
            "access_log": [{
                "name": "gw",
                "path": "/tmp/gw.jsonl",
                "format": "json",
                "asset": "api",
                "fields": {
                    "ts": "timestamp",
                    "src": "client_ip",
                    "uri": "request.uri",
                    "body": "request.body",
                    "headers": "request.headers",
                },
            }],
        })
        self.assertEqual(cfg.access_logs[0].fields["body"], "request.body")
        self.assertEqual(cfg.access_logs[0].fields["headers"], "request.headers")

    def test_distributed_and_automation_config_defaults_and_validation(self) -> None:
        cfg = config_from_dict({})
        self.assertEqual(cfg.detect["distributed_window_s"], 300.0)
        self.assertEqual(cfg.detect["distributed_min_sources"], 3)
        self.assertEqual(cfg.detect["distributed_min_paths"], 5)
        self.assertEqual(cfg.detect["automation_window_s"], 60.0)
        self.assertEqual(cfg.detect["automation_min_requests"], 25)
        self.assertEqual(len(cfg.detect["automation_static_extensions"]), 13)

        with self.assertRaises(ConfigError) as ctx:
            config_from_dict({
                "detect": {
                    "distributed_window_s": 0,
                    "distributed_min_sources": 1,
                    "distributed_min_paths": 0,
                    "automation_window_s": 0,
                    "automation_min_requests": 0,
                    "automation_static_extensions": ["js"],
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

    def test_allowlist_engine_default_and_summary(self) -> None:
        cfg = config_from_dict({})
        self.assertTrue(cfg.engine["allowlist_enabled"])
        self.assertEqual(cfg.allowlist, [])
        s = summary(cfg)
        self.assertEqual(s["allowlist"], [])


if __name__ == "__main__":
    unittest.main()
