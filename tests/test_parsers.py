"""Tests for access-log (nginx/envoy/generic) and Suricata eve.json parsers."""

from __future__ import annotations

import json
import unittest

from aof_watch.config import AccessLogCfg, default_config
from aof_watch.entity import TrustedProxies
from aof_watch.ingest.parsers import AccessLogParser, EveParser, ParseError
from aof_watch.model import AlertEvent, Event, LivenessEvent


class TestAccessLogParser(unittest.TestCase):
    def test_nginx_json_xff_and_hosts_mapping(self) -> None:
        cfg = AccessLogCfg(
            name="ingress",
            path="/tmp/x",
            format="nginx-json",
            asset="default-app",
            hosts={
                "api.example.org:8443": "api-8443",
                "api.example.org": "api-app",
                "*.example.org": "wild-app",
                "*.sub.example.org": "sub-app",
            },
        )
        proxies = TrustedProxies(["10.0.0.0/8", "172.16.0.0/12"])
        parser = AccessLogParser(cfg, proxies)

        # Peer is trusted proxy; XFF has spoofed leftmost + real client + internal proxy.
        line = json.dumps({
            "time_iso8601": "2026-12-15T10:00:00Z",
            "remote_addr": "10.0.0.5",
            "http_x_forwarded_for": "1.1.1.1, 198.51.100.42, 172.16.0.9",
            "request_method": "GET",
            "request_uri": "/items?id=7",
            "status": 200,
            "http_user_agent": "curl/8.5.0",
            "http_host": "a.sub.example.org",
            "body_bytes_sent": 512,
        })
        ev = parser.parse(line)
        self.assertIsInstance(ev, Event)
        self.assertEqual(ev.src, "198.51.100.42")
        self.assertEqual(ev.peer, "10.0.0.5")
        self.assertEqual(ev.asset, "sub-app")
        self.assertEqual(ev.path, "/items")
        self.assertEqual(ev.query, "id=7")
        self.assertEqual(ev.uri, "/items?id=7")
        self.assertEqual(ev.bytes, 512)

        # Exact host:port wins over bare host.
        ev2 = parser.parse(json.dumps({
            "time_iso8601": "2026-12-15T10:00:01Z",
            "remote_addr": "203.0.113.9",  # NOT a trusted proxy -> ignore XFF
            "http_x_forwarded_for": "198.51.100.99",
            "request_method": "POST",
            "request_uri": "/login",
            "status": 401,
            "http_host": "api.example.org:8443",
            "request_body": "username=bob&password=bad",
        }))
        self.assertEqual(ev2.src, "203.0.113.9")
        self.assertEqual(ev2.asset, "api-8443")
        self.assertEqual(ev2.user, "bob")

    def test_envoy_json_preset(self) -> None:
        cfg = AccessLogCfg(name="envoy", path="/tmp/e", format="envoy-json", asset="app")
        parser = AccessLogParser(cfg, TrustedProxies([]))
        ev = parser.parse(json.dumps({
            "start_time": "2026-12-15T10:05:00.250Z",
            "downstream_remote_address": "198.51.100.7:54321",
            "method": "GET",
            "path": "/health?verbose=1",
            "response_code": 200,
            "user_agent": "kube-probe/1.30",
            "authority": "app.local",
            "bytes_sent": 42,
        }))
        self.assertEqual(ev.src, "198.51.100.7")
        self.assertEqual(ev.method, "GET")
        self.assertEqual(ev.path, "/health")
        self.assertEqual(ev.query, "verbose=1")
        self.assertEqual(ev.status, 200)
        self.assertEqual(ev.ua, "kube-probe/1.30")

    def test_generic_json_dotted_keys_and_list_index(self) -> None:
        cfg = AccessLogCfg(
            name="custom",
            path="/tmp/c",
            format="json",
            asset="app",
            fields={
                "ts": "meta.ts",
                "src": "net.hops.0.ip",
                "method": "req.method",
                "uri": "req.url",
                "status": "resp.code",
                "ua": "req.headers.user-agent.0",
                "user": "auth.user",
            },
        )
        parser = AccessLogParser(cfg, TrustedProxies([]))
        ev = parser.parse(json.dumps({
            "meta": {"ts": "2026-12-15T11:00:00Z"},
            "net": {"hops": [{"ip": "2001:db8:abcd:1234::99"}]},
            "req": {"method": "post", "url": "/auth", "headers": {"user-agent": ["python-httpx/0.27"]}},
            "resp": {"code": 403},
            "auth": {"user": "carol"},
        }))
        self.assertEqual(ev.src, "2001:db8:abcd:1234::99")
        self.assertEqual(ev.entity, "2001:db8:abcd:1234::/64")
        self.assertEqual(ev.method, "POST")
        self.assertEqual(ev.ua, "python-httpx/0.27")
        self.assertEqual(ev.user, "carol")

    def test_malformed_lines_raise_parse_error_only(self) -> None:
        parser = AccessLogParser(AccessLogCfg(name="x", path="", format="nginx-json", asset="app"), TrustedProxies())
        for bad in ("", "not json", "[1,2,3]", "{}", '{"time_iso8601":"bad","remote_addr":"1.2.3.4","request_uri":"/"}'):
            with self.assertRaises(ParseError):
                parser.parse(bad)


class TestEveParser(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = default_config(asset=[{"name": "web", "ip": "10.0.0.10", "ports": [8080]}])
        self.parser = EveParser(self.cfg, TrustedProxies(["10.0.0.1/32"]))

    def test_eve_http(self) -> None:
        ev = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:00.100000+0000",
            "event_type": "http",
            "src_ip": "198.51.100.11",
            "dest_ip": "10.0.0.10",
            "dest_port": 8080,
            "http": {
                "hostname": "web.local",
                "url": "/search?q=1",
                "http_method": "GET",
                "status": 200,
                "http_user_agent": "sqlmap/1.8",
                "length": 1200,
            },
        }))
        self.assertIsInstance(ev, Event)
        assert isinstance(ev, Event)
        self.assertEqual(ev.asset, "web")
        self.assertEqual(ev.src, "198.51.100.11")
        self.assertEqual(ev.path, "/search")
        self.assertEqual(ev.query, "q=1")
        self.assertEqual(ev.ua, "sqlmap/1.8")

    def test_eve_alert_metadata_and_fallback_and_default(self) -> None:
        # Metadata wins.
        a1 = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:01Z",
            "event_type": "alert",
            "src_ip": "10.0.0.10",  # response-direction rule -> flips to attacker IP
            "dest_ip": "198.51.100.11",
            "src_port": 8080,
            "dest_port": 44444,
            "alert": {
                "signature": "Custom RCE Output",
                "signature_id": 9999999,
                "metadata": {"aofw_category": ["exploit-success"], "aofw_severity": ["critical"]},
            },
        }))
        self.assertIsInstance(a1, AlertEvent)
        assert isinstance(a1, AlertEvent)
        self.assertEqual(a1.src, "198.51.100.11")
        self.assertEqual(a1.asset, "web")
        self.assertEqual(a1.category, "exploit-success")
        self.assertEqual(a1.severity, "critical")

        # Fallback to data/suricata_map.toml (sid 9100004 -> vuln-confirmed / high).
        a2 = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:02Z",
            "event_type": "alert",
            "src_ip": "198.51.100.11",
            "dest_ip": "10.0.0.10",
            "dest_port": 8080,
            "alert": {"signature": "DB error", "signature_id": 9100004},
        }))
        assert isinstance(a2, AlertEvent)
        self.assertEqual(a2.category, "vuln-confirmed")
        self.assertEqual(a2.severity, "high")

        # Unknown SID without metadata -> default attack-attempt / medium.
        a3 = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:03Z",
            "event_type": "alert",
            "src_ip": "198.51.100.11",
            "dest_ip": "10.0.0.10",
            "dest_port": 8080,
            "alert": {"signature": "Generic probe", "signature_id": 1234567},
        }))
        assert isinstance(a3, AlertEvent)
        self.assertEqual(a3.category, "attack-attempt")
        self.assertEqual(a3.severity, "medium")

    def test_eve_alert_adf_metadata_fallback(self) -> None:
        # Rules written for ADF carry adf_category / adf_severity metadata (Suricata emits
        # metadata as a list of "key value" strings); those keys are honoured too.
        a = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:05Z",
            "event_type": "alert",
            "src_ip": "10.0.0.10",
            "dest_ip": "198.51.100.11",
            "src_port": 8080,
            "dest_port": 44445,
            "alert": {
                "signature": "ADF command output in response (RCE SUCCEEDED)",
                "signature_id": 9261053,
                "metadata": ["adf_severity critical", "adf_category exploit-success"],
            },
        }))
        assert isinstance(a, AlertEvent)
        self.assertEqual(a.category, "exploit-success")
        self.assertEqual(a.severity, "critical")

    def test_eve_stats_is_liveness(self) -> None:
        lv = self.parser.parse(json.dumps({
            "timestamp": "2026-12-15T12:00:04Z",
            "event_type": "stats",
            "stats": {"uptime": 300},
        }))
        self.assertIsInstance(lv, LivenessEvent)
        assert isinstance(lv, LivenessEvent)
        self.assertEqual(lv.event_type, "stats")


if __name__ == "__main__":
    unittest.main()
