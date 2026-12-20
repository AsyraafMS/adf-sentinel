"""Offline unit, integration, and CLI tests for ADF Sentinel brandwatch (no sockets)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from typing import Any
from unittest import mock

from adf_sentinel import ALERT_SCHEMA
from adf_sentinel.brandwatch.candidates import (
    generate_candidates,
    generate_candidates_for_domains,
    is_valid_domain,
    is_valid_label,
)
from adf_sentinel.brandwatch.enrich import (
    EnrichmentError,
    SsrfBlockedError,
    Transport,
    baseline,
    enrich_candidate,
    http as enrich_http,
    is_public_ip,
    parse_html,
    parse_peercert,
    parse_rdap,
    rdap as enrich_rdap,
    safe_http_fetch,
    tls as enrich_tls,
)
from adf_sentinel.brandwatch.runner import BrandwatchError, load_state, run_brandwatch
from adf_sentinel.brandwatch.scoring import WEIGHTS, score_candidate, score_to_severity
from adf_sentinel.cli import main as cli_main
from adf_sentinel.config import default_config
from adf_sentinel.dashboard.data import build_alerts, build_summary
from adf_sentinel.policy import Policy

REQUIRED_ALERT_KEYS = {
    "schema", "id", "type", "created_utc", "severity", "category", "title", "basis",
    "asset", "source", "first_utc", "last_utc", "count", "detections", "evidence",
    "features", "recommended", "policy", "suppressed_before",
}

DEFAULT_KEYWORDS = ["login", "secure", "verify", "support", "account", "update", "signin"]
DEFAULT_TLDS = ["com", "net", "org", "co", "io", "my", "xyz", "top", "info", "online", "site", "click"]


class TestCandidates(unittest.TestCase):
    def test_deterministic_and_expected_families(self) -> None:
        c1 = generate_candidates(
            "asyraafms.com",
            keywords=DEFAULT_KEYWORDS,
            tlds=DEFAULT_TLDS,
            max_candidates=500,
        )
        c2 = generate_candidates(
            "asyraafms.com",
            keywords=DEFAULT_KEYWORDS,
            tlds=DEFAULT_TLDS,
            max_candidates=500,
        )
        self.assertEqual(c1, c2)
        by_name = dict(c1)

        # Excludes protected domain and subdomains.
        self.assertNotIn("asyraafms.com", by_name)
        self.assertFalse(any(name.endswith(".asyraafms.com") for name in by_name))

        # Expected typos (deletion, transposition, duplication, keyboard).
        self.assertIn("asyrafms.com", by_name)
        self.assertIn("typo:deletion", by_name["asyrafms.com"])
        self.assertIn("asyarafms.com", by_name)
        self.assertIn("typo:transposition", by_name["asyarafms.com"])
        self.assertIn("aasyraafms.com", by_name)
        self.assertIn("typo:duplication", by_name["aasyraafms.com"])
        self.assertTrue(any("typo:keyboard" in tags for tags in by_name.values()))

        # Expected ASCII & IDN punycode homoglyphs.
        self.assertIn("4syraafms.com", by_name)
        self.assertIn("homoglyph:ascii", by_name["4syraafms.com"])
        idn_cands = [name for name, tags in c1 if name.startswith("xn--") and "homoglyph:idn" in tags]
        self.assertGreaterEqual(len(idn_cands), 3)

        # Expected combosquats, TLD swaps, and hyphenations.
        self.assertIn("asyraafms-login.com", by_name)
        self.assertIn("combosquat", by_name["asyraafms-login.com"])
        self.assertIn("asyraafms.net", by_name)
        self.assertIn("tld-swap", by_name["asyraafms.net"])
        self.assertIn("asyraafms.my", by_name)
        self.assertTrue(any("hyphenation" in tags for tags in by_name.values()))

        # Multi-reason candidates have merged, sorted reason lists.
        self.assertIn("asyraafns.com", by_name)
        self.assertEqual(by_name["asyraafns.com"], ["homoglyph:ascii", "typo:keyboard"])
        self.assertIn("asyraafms-login.net", by_name)
        self.assertEqual(by_name["asyraafms-login.net"], ["combosquat", "tld-swap"])

        # Output is deterministically sorted by candidate name and every candidate is valid DNS.
        names = [name for name, _ in c1]
        self.assertEqual(names, sorted(names))
        self.assertTrue(all(is_valid_domain(name) for name in names))

    def test_max_candidates_round_robin_no_starvation(self) -> None:
        cands = generate_candidates(
            "asyraafms.com",
            keywords=DEFAULT_KEYWORDS,
            tlds=DEFAULT_TLDS,
            max_candidates=18,
        )
        self.assertEqual(len(cands), 18)
        all_tags = {tag for _, tags in cands for tag in tags}
        # All algorithm families must be represented under a tight cap.
        for expected_tag in (
            "typo:deletion",
            "typo:transposition",
            "typo:duplication",
            "typo:keyboard",
            "homoglyph:ascii",
            "homoglyph:idn",
            "combosquat",
            "tld-swap",
            "hyphenation",
        ):
            self.assertIn(expected_tag, all_tags, f"starved algorithm {expected_tag}")

    def test_multi_domain_round_robin_and_cross_exclusion(self) -> None:
        rows = generate_candidates_for_domains(
            ["asyraafms.com", "asyraafms.net"],
            keywords=["login"],
            tlds=["com", "net", "org"],
            max_candidates=20,
        )
        self.assertEqual(len(rows), 20)
        brands = {b for b, _, _ in rows}
        self.assertEqual(brands, {"asyraafms.com", "asyraafms.net"})
        cands = [c for _, c, _ in rows]
        self.assertEqual(len(cands), len(set(cands)))
        self.assertNotIn("asyraafms.com", cands)
        self.assertNotIn("asyraafms.net", cands)

    def test_label_and_domain_validation(self) -> None:
        self.assertTrue(is_valid_label("abc-123"))
        self.assertTrue(is_valid_label("xn--asyrafms-46g"))
        self.assertFalse(is_valid_label(""))
        self.assertFalse(is_valid_label("-leading"))
        self.assertFalse(is_valid_label("trailing-"))
        self.assertFalse(is_valid_label("a" * 64))
        self.assertFalse(is_valid_label("ab--cd"))  # non-xn-- R-LDH double hyphen
        self.assertFalse(is_valid_label("xn--"))

        self.assertTrue(is_valid_domain("asyraafms.com"))
        self.assertTrue(is_valid_domain("xn--asyrafms-46g.com"))
        self.assertFalse(is_valid_domain("localhost"))
        self.assertFalse(is_valid_domain("UPPER.com"))
        self.assertFalse(is_valid_domain("1.2.3.4"))
        self.assertFalse(is_valid_domain("a..b.com"))

        # Very long label: combosquats exceeding 63 chars are cleanly filtered out.
        long_domain = ("a" * 58) + ".com"
        cands = generate_candidates(long_domain, keywords=["verylongkeyword"], tlds=["net"], max_candidates=100)
        self.assertTrue(all(is_valid_domain(name) for name, _ in cands))
        self.assertFalse(any("verylongkeyword" in name for name, _ in cands))

        # Subdomain of an excluded domain is also filtered out.
        cands_sub = generate_candidates(
            "portal.asyraafms.com",
            keywords=["login"],
            tlds=["com"],
            max_candidates=50,
            exclude={"asyraafms.com"},
        )
        self.assertFalse(any(name == "asyraafms.com" or name.endswith(".asyraafms.com") for name, _ in cands_sub))


class TestScoring(unittest.TestCase):
    def test_weights_sum_thresholds_and_cap(self) -> None:
        # Resolves only -> 0.15 (low)
        r_low = score_candidate("asyraafms.com", resolves=True, reasons=["typo:deletion"])
        self.assertEqual(r_low.score, 0.15)
        self.assertEqual(r_low.severity, "low")
        self.assertEqual(r_low.signals, {"resolves": WEIGHTS["resolves"]})

        # Resolves (0.15) + RDAP < 90d (0.10) + TLS (0.10) = 0.35 -> medium boundary
        r_med = score_candidate(
            "asyraafms.com",
            resolves=True,
            reasons=["typo:deletion"],
            rdap_age_days=45.0,
            tls_san=["asyrafms.com"],
        )
        self.assertEqual(r_med.score, 0.35)
        self.assertEqual(r_med.severity, "medium")

        # Resolves (0.15) + RDAP < 30d (0.25) + title (0.20) = 0.60 -> high boundary
        r_high = score_candidate(
            "asyraafms.com",
            resolves=True,
            reasons=["combosquat"],
            rdap_age_days=5.0,
            title="AsyraafMS Account Portal",
        )
        self.assertEqual(r_high.score, 0.60)
        self.assertEqual(r_high.severity, "high")

        # All signals active -> raw sum 1.15, clamped to 1.00 (high)
        r_max = score_candidate(
            "asyraafms.com",
            resolves=True,
            reasons=["combosquat", "tld-swap"],
            rdap_age_days=2.0,
            title="Sign in to AsyraafMS",
            favicon_sha256="deadbeef" * 8,
            password_form=True,
            password_inputs=1,
            tls_subject="asyraafms-login.xyz",
            tls_san=["asyraafms-login.xyz"],
            baseline={"favicon_sha256": "DEADBEEF" * 8, "title": "AsyraafMS"},
        )
        self.assertEqual(r_max.score, 1.0)
        self.assertEqual(r_max.severity, "high")
        self.assertEqual(len(r_max.signals), 7)

        # Unrelated generic cert and old RDAP do not add weight.
        r_benign = score_candidate(
            "asyraafms.com",
            resolves=True,
            reasons=["tld-swap"],
            rdap_age_days=400.0,
            title="Domain Parked",
            favicon_sha256="1111" * 16,
            password_form=False,
            tls_subject="parking.hosting.example",
            tls_san=["*.hosting.example"],
            baseline={"favicon_sha256": "2222" * 16, "title": "AsyraafMS"},
        )
        self.assertEqual(r_benign.score, 0.15)
        self.assertEqual(r_benign.severity, "low")

        # IDN punycode cert matches brand label via homoglyph folding.
        idn_san = ("asyr\u0430afms").encode("idna").decode("ascii") + ".com"
        r_idn = score_candidate("asyraafms.com", resolves=True, tls_san=[idn_san])
        self.assertIn("tls_brand", r_idn.signals)
        self.assertEqual(r_idn.score, 0.25)

        self.assertEqual(score_to_severity(0.0), "low")
        self.assertEqual(score_to_severity(0.34), "low")
        self.assertEqual(score_to_severity(0.35), "medium")
        self.assertEqual(score_to_severity(0.59), "medium")
        self.assertEqual(score_to_severity(0.60), "high")
        self.assertEqual(score_to_severity(1.0), "high")


class TestEnrichment(unittest.TestCase):
    def test_ssrf_guard_public_and_private_ips(self) -> None:
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("1.1.1.1"))
        self.assertTrue(is_public_ip("2606:2800:220:1:248:1893:25c8:1946"))
        for bad in ("127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254",
                    "0.0.0.0", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "not-an-ip"):
            self.assertFalse(is_public_ip(bad), f"expected {bad} blocked")

    def test_private_ip_blocked_from_http_and_tls(self) -> None:
        http_calls: list[str] = []
        tls_calls: list[str] = []

        def fake_dns(name: str) -> list[str]:
            if name == "internal-phish.com":
                return ["10.0.0.42"]
            if name == "mixed-phish.com":
                return ["93.184.216.34", "127.0.0.1"]
            return []

        def fake_fetch(url: str, max_bytes: int, timeout: float) -> tuple[int, dict[str, str], bytes, str]:
            http_calls.append(url)
            return 200, {}, b"<title>Secret</title>", url

        def fake_tls(name: str, timeout: float) -> dict[str, Any] | None:
            tls_calls.append(name)
            return None

        transport = Transport(dns_lookup=fake_dns, http_fetch=fake_fetch, tls_cert=fake_tls, now=lambda: 1_797_000_000.0)

        h = enrich_http("internal-phish.com", transport=transport)
        self.assertTrue(h["blocked_private_ip"])
        self.assertEqual(http_calls, [])

        c = enrich_tls("internal-phish.com", transport=transport)
        self.assertIsNone(c)
        self.assertEqual(tls_calls, [])

        enr = enrich_candidate("mixed-phish.com", transport=transport)
        self.assertTrue(enr.resolves)
        self.assertTrue(enr.ssrf_blocked)
        self.assertIsNone(enr.http)
        self.assertIsNone(enr.tls)
        # Only RDAP (rdap.org) was fetched, never mixed-phish.com.
        self.assertTrue(all(u.startswith("https://rdap.org/") for u in http_calls))
        self.assertEqual(tls_calls, [])

        # Unresolved candidate makes zero HTTP/TLS/RDAP calls.
        http_calls.clear()
        unres = enrich_candidate("does-not-exist.invalid", transport=transport)
        self.assertFalse(unres.resolves)
        self.assertEqual(http_calls, [])

    def test_safe_http_fetch_redirect_ssrf_and_hop_cap(self) -> None:
        def fake_dns(host: str) -> list[str]:
            return {
                "public.example": ["93.184.216.34"],
                "hop2.example": ["1.1.1.1"],
                "internal.example": ["127.0.0.1"],
            }.get(host, [])

        class _FakeResp:
            def __init__(self, status: int, headers: dict[str, str], body: bytes, url: str) -> None:
                self.status = status
                self.headers = headers
                self._body = body
                self.url = url

            def read(self, n: int = -1) -> bytes:
                return self._body[:n] if n >= 0 else self._body

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_a: Any) -> None:
                pass

        # Redirect to private IP must be refused before connecting.
        def opener_private_redir(req: Any, _timeout: float) -> _FakeResp:
            if req.full_url == "https://public.example/":
                raise urllib.error.HTTPError(
                    req.full_url, 302, "Found", {"Location": "http://internal.example/admin"}, None
                )
            raise AssertionError(f"should never connect to {req.full_url}")

        with self.assertRaises(SsrfBlockedError):
            safe_http_fetch("https://public.example/", 1024, 5.0, dns_fn=fake_dns, opener_fn=opener_private_redir)

        # Redirect loop exceeding 3 hops fails cleanly.
        def opener_loop(req: Any, _timeout: float) -> _FakeResp:
            return _FakeResp(302, {"Location": "https://hop2.example/next"}, b"", req.full_url)

        with self.assertRaises(EnrichmentError):
            safe_http_fetch("https://public.example/", 1024, 5.0, dns_fn=fake_dns, opener_fn=opener_loop)

        # Valid 1-hop public redirect succeeds and respects byte cap.
        def opener_ok(req: Any, _timeout: float) -> _FakeResp:
            if req.full_url == "https://public.example/":
                return _FakeResp(301, {"Location": "https://hop2.example/landing"}, b"", req.full_url)
            return _FakeResp(200, {"Content-Type": "text/html"}, b"0123456789abcdef", req.full_url)

        st, _hdrs, body, final = safe_http_fetch("https://public.example/", 10, 5.0, dns_fn=fake_dns, opener_fn=opener_ok)
        self.assertEqual(st, 200)
        self.assertEqual(body, b"0123456789")
        self.assertEqual(final, "https://hop2.example/landing")

    def test_rdap_parse_and_error_tolerance(self) -> None:
        now_ts = 1_797_379_200.0  # 2026-12-16T00:00:00Z
        doc = {
            "events": [
                {"eventAction": "last changed", "eventDate": "2026-12-15T00:00:00Z"},
                {"eventAction": "registration", "eventDate": "2026-12-06T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]],
                }
            ],
        }
        parsed = parse_rdap(doc, now_ts=now_ts)
        self.assertEqual(parsed["registered_utc"], "2026-12-06T00:00:00Z")
        self.assertEqual(parsed["registrar"], "Example Registrar")
        self.assertEqual(parsed["age_days"], 10.0)

        # 404 and transport exceptions are tolerated -> all None.
        t_404 = Transport(http_fetch=lambda u, m, t: (404, {}, b"", u), now=lambda: now_ts)
        self.assertEqual(
            enrich_rdap("missing.xyz", transport=t_404),
            {"registered_utc": None, "registrar": None, "age_days": None},
        )

        def boom(_u: str, _m: int, _t: float) -> tuple[int, dict[str, str], bytes, str]:
            raise RuntimeError("rdap down")

        t_err = Transport(http_fetch=boom, now=lambda: now_ts)
        self.assertEqual(
            enrich_rdap("error.xyz", transport=t_err),
            {"registered_utc": None, "registrar": None, "age_days": None},
        )

    def test_html_parser_favicon_ssrf_and_http_fallback(self) -> None:
        html = (
            "<html><head><title>  AsyraafMS   Sign In </title>"
            '<link rel="icon" href="http://169.254.169.254/latest/meta-data">'
            '<link rel="shortcut icon" href="/assets/brand.ico">'
            '<script src="https://cdn.evil.test/kit.js"></script>'
            '<script src="/local.js"></script>'
            "</head><body>"
            '<form method="POST" action="/auth/login">'
            '<input type="email" name="user">'
            '<input type="password" name="pass">'
            "</form></body></html>"
        )
        parsed = parse_html(html, page_host="asyrafms.com")
        self.assertEqual(parsed["title"], "AsyraafMS Sign In")
        self.assertEqual(parsed["password_inputs"], 1)
        self.assertTrue(parsed["form_posts"])
        self.assertTrue(parsed["password_form"])
        self.assertEqual(parsed["external_script_hosts"], ["cdn.evil.test"])
        self.assertEqual(parsed["icon_hrefs"], ["http://169.254.169.254/latest/meta-data", "/assets/brand.ico"])

        # Benign newsletter form is not flagged as a password/login form.
        benign = parse_html('<title>News</title><form method="post" action="/subscribe"><input type="email"></form>')
        self.assertFalse(benign["password_form"])
        self.assertTrue(benign["form_posts"])

        # Full http() with HTTPS failure -> HTTP fallback, SSRF favicon skipped, valid favicon hashed.
        favicon_bytes = b"\x00\x00\x01\x00FAKEICO"
        expected_hash = hashlib.sha256(favicon_bytes).hexdigest()
        fetched_urls: list[str] = []

        def fake_fetch(url: str, max_bytes: int, timeout: float) -> tuple[int, dict[str, str], bytes, str]:
            fetched_urls.append(url)
            if url.startswith("https://"):
                raise EnrichmentError("TLS refused")
            if url == "http://asyrafms.com/":
                return 200, {"content-type": "text/html"}, html.encode("utf-8"), url
            if url == "http://asyrafms.com/assets/brand.ico":
                return 200, {"content-type": "image/x-icon"}, favicon_bytes, url
            return 404, {}, b"", url

        transport = Transport(
            dns_lookup=lambda h: ["93.184.216.34"] if h == "asyrafms.com" else [],
            http_fetch=fake_fetch,
            tls_cert=lambda _h, _t: None,
            now=lambda: 1_797_379_200.0,
        )
        info = enrich_http("asyrafms.com", transport=transport)
        self.assertEqual(info["title"], "AsyraafMS Sign In")
        self.assertEqual(info["password_inputs"], 1)
        self.assertTrue(info["password_form"])
        self.assertEqual(info["favicon_sha256"], expected_hash)
        # Metadata IP favicon URL was never requested!
        self.assertFalse(any("169.254.169.254" in u for u in fetched_urls))

        # Baseline lookup uses same http+favicon helper.
        base = baseline("asyrafms.com", transport=transport)
        self.assertEqual(base["favicon_sha256"], expected_hash)
        self.assertEqual(base["title"], "AsyraafMS Sign In")
        self.assertEqual(base["fetched_utc"], "2026-12-16T00:00:00Z")

    def test_tls_peercert_dict_parsing(self) -> None:
        raw_cert = {
            "subject": ((("commonName", "asyraafms-login.com"),),),
            "issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),), (("commonName", "R3"),)),
            "notBefore": "Dec  1 00:00:00 2026 GMT",
            "subjectAltName": (("DNS", "asyraafms-login.com"), ("DNS", "www.asyraafms-login.com"), ("IP Address", "93.184.216.34")),
        }
        parsed = parse_peercert(raw_cert)
        assert parsed is not None
        self.assertEqual(parsed["subject"], "asyraafms-login.com")
        self.assertEqual(parsed["issuer"], "Let's Encrypt")
        self.assertEqual(parsed["san"], ["asyraafms-login.com", "www.asyraafms-login.com"])
        self.assertEqual(parsed["not_before_utc"], "2026-12-01T00:00:00Z")

        t = Transport(
            dns_lookup=lambda _h: ["93.184.216.34"],
            tls_cert=lambda _h, _t: raw_cert,
        )
        self.assertEqual(enrich_tls("asyraafms-login.com", transport=t), parsed)
        self.assertIsNone(parse_peercert(None))


class TestRunnerAndCLI(unittest.TestCase):
    def _make_fake_env(
        self,
        *,
        clock_box: list[float],
        phish_severity_mode: dict[str, str],
        http_error_domain: str | None = None,
    ) -> Transport:
        brand_ico = b"\x00\x00\x01\x00BRAND-FAVICON"
        benign_ico = b"\x00\x00\x01\x00OTHER-FAVICON"

        def fake_dns(host: str) -> list[str]:
            table = {
                "asyraafms.com": ["93.184.216.10"],
                "asyraafms-login.com": ["93.184.216.99"],
                "asyrafms.com": ["93.184.216.88"],
                "asyraafms.net": ["93.184.216.77"],
            }
            return table.get(host, [])

        def fake_fetch(url: str, max_bytes: int, timeout: float) -> tuple[int, dict[str, str], bytes, str]:
            if url.startswith("https://rdap.org/domain/"):
                dom = url.rsplit("/", 1)[-1]
                if dom == "asyraafms-login.com":
                    doc = {"events": [{"eventAction": "registration", "eventDate": "2026-12-10T00:00:00Z"}]}
                    return 200, {"content-type": "application/json"}, json.dumps(doc).encode(), url
                if dom == "asyrafms.com":
                    reg = "2026-12-14T00:00:00Z" if phish_severity_mode.get("asyrafms.com") == "escalated" else "2020-01-01T00:00:00Z"
                    doc = {"events": [{"eventAction": "registration", "eventDate": reg}]}
                    return 200, {"content-type": "application/json"}, json.dumps(doc).encode(), url
                return 404, {}, b"", url

            if http_error_domain and f"://{http_error_domain}/" in url:
                raise EnrichmentError("connection reset by peer")

            if url == "https://asyraafms.com/":
                return 200, {"content-type": "text/html"}, b"<title>AsyraafMS Official</title>", url
            if url == "https://asyraafms.com/favicon.ico":
                return 200, {}, brand_ico, url

            if url == "https://asyraafms-login.com/":
                # Include a credential token in the title to verify redaction before output.
                html = (
                    b"<title>AsyraafMS Login token=SuperSecretToken123</title>"
                    b'<form method="POST" action="/login"><input type="password" name="p"></form>'
                )
                return 200, {"content-type": "text/html"}, html, url
            if url == "https://asyraafms-login.com/favicon.ico":
                return 200, {}, brand_ico, url

            if url == "https://asyrafms.com/":
                if phish_severity_mode.get("asyrafms.com") == "escalated":
                    html = b'<title>AsyraafMS Verify Account</title><form method="POST"><input type="password"></form>'
                else:
                    html = b"<title>Unrelated Personal Blog</title><p>Hello world</p>"
                return 200, {"content-type": "text/html"}, html, url
            if url == "https://asyrafms.com/favicon.ico":
                return 200, {}, (brand_ico if phish_severity_mode.get("asyrafms.com") == "escalated" else benign_ico), url

            if url == "https://asyraafms.net/":
                return 200, {"content-type": "text/html"}, b"<title>For Sale</title>", url
            return 404, {}, b"", url

        def fake_tls(name: str, _timeout: float) -> dict[str, Any] | None:
            if name == "asyraafms-login.com":
                return {
                    "subject": ((("commonName", "asyraafms-login.com"),),),
                    "issuer": ((("organizationName", "Let's Encrypt"),),),
                    "notBefore": "Dec 10 00:00:00 2026 GMT",
                    "subjectAltName": (("DNS", "asyraafms-login.com"),),
                }
            if name == "asyrafms.com":
                if phish_severity_mode.get("asyrafms.com") == "escalated":
                    return {
                        "subject": ((("commonName", "asyrafms.com"),),),
                        "issuer": ((("organizationName", "Let's Encrypt"),),),
                        "notBefore": "Dec 14 00:00:00 2026 GMT",
                        "subjectAltName": (("DNS", "asyrafms.com"),),
                    }
                return {
                    "subject": ((("commonName", "parking.generic-host.example"),),),
                    "issuer": ((("organizationName", "Generic CA"),),),
                    "notBefore": "Jan  1 00:00:00 2024 GMT",
                    "subjectAltName": (("DNS", "*.generic-host.example"),),
                }
            return None

        return Transport(
            dns_lookup=fake_dns,
            http_fetch=fake_fetch,
            tls_cert=fake_tls,
            now=lambda: clock_box[0],
        )

    def test_runner_end_to_end_state_diff_escalation_rescan_and_dashboard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            alerts_path = os.path.join(td, "alerts.jsonl")
            state_path = os.path.join(td, "state", "brandwatch.json")
            cfg = default_config(
                base_dir=td,
                engine={"state_dir": os.path.join(td, "state")},
                policy={"min_severity": "low", "kill_switch_file": ""},
                brandwatch={
                    "domains": ["asyraafms.com"],
                    "keywords": ["login"],
                    "tlds": ["com", "net"],
                    "max_candidates": 200,
                    "state_file": state_path,
                },
                notify=[{
                    "name": "audit-file",
                    "type": "file",
                    "enabled": True,
                    "path": alerts_path,
                    "min_severity": "low",
                }],
            )
            clock = [1_797_379_200.0]  # 2026-12-16T00:00:00Z
            mode: dict[str, str] = {}
            transport = self._make_fake_env(clock_box=clock, phish_severity_mode=mode, http_error_domain="asyraafms.net")

            # Run 1: phishy candidate -> high, benign lookalike -> low, errored candidate -> low + error recorded.
            res1 = run_brandwatch(cfg, notify=True, transport=transport)
            s1 = res1.summary()
            self.assertEqual(s1["domains"], ["asyraafms.com"])
            self.assertGreater(s1["candidates"], 10)
            self.assertEqual(s1["resolved"], 3)
            self.assertEqual(s1["scored"], 3)
            self.assertEqual(s1["alerts"], 3)
            self.assertEqual(s1["unchanged"], 0)
            self.assertEqual(s1["errors"], 1)

            by_key = {a["evidence"][0]["domain"]: a for a in res1.alerts}
            self.assertIn("asyraafms-login.com", by_key)
            self.assertIn("asyrafms.com", by_key)
            self.assertIn("asyraafms.net", by_key)

            phish = by_key["asyraafms-login.com"]
            self.assertEqual(set(phish.keys()), REQUIRED_ALERT_KEYS)
            self.assertEqual(phish["schema"], ALERT_SCHEMA)
            self.assertEqual(phish["category"], "brand-impersonation")
            self.assertEqual(phish["severity"], "high")
            self.assertEqual(phish["basis"], "inferred")
            self.assertEqual(phish["asset"]["name"], "asyraafms.com")
            self.assertEqual(phish["source"]["ip"], "93.184.216.99")
            self.assertEqual(phish["source"]["entity"], "asyraafms-login.com")
            self.assertIn("asyraafms-login.com", phish["title"])
            self.assertEqual(phish["detections"][0]["rule"], "adfs:brandwatch")
            self.assertEqual(phish["features"]["candidate_of"], "asyraafms.com")
            self.assertGreaterEqual(phish["features"]["score"], 0.60)
            self.assertTrue(phish["evidence"][0]["password_form"])
            self.assertEqual(phish["evidence"][0]["rdap_age_days"], 6.0)
            self.assertIn("asyraafms-login.com", phish["evidence"][0]["tls_san"])
            # Secret token in attacker title was redacted, while signal weights in msg stay readable!
            self.assertNotIn("SuperSecretToken123", json.dumps(phish))
            self.assertIn("password_form (+0.15)", phish["detections"][0]["msg"])
            self.assertNotIn("[REDACTED]", phish["detections"][0]["msg"])

            benign = by_key["asyrafms.com"]
            self.assertEqual(benign["severity"], "low")
            self.assertEqual(benign["features"]["score"], 0.15)

            errored = by_key["asyraafms.net"]
            self.assertIn("error", errored["features"]["signals"])

            # Verify state file persisted with baseline and seen entries.
            st = load_state(state_path)
            self.assertEqual(st["version"], 1)
            self.assertIn("asyraafms.com", st["baseline"])
            self.assertIsNotNone(st["baseline"]["asyraafms.com"]["favicon_sha256"])
            self.assertEqual(st["seen"]["asyraafms-login.com"]["severity"], "high")
            self.assertEqual(st["seen"]["asyrafms.com"]["severity"], "low")

            # Verify dashboard automatically sees brand-impersonation category from file channel.
            dash_sum = build_summary([alerts_path])
            self.assertEqual(dash_sum["totals"]["by_category"]["brand-impersonation"], 3)
            dash_alerts = build_alerts([alerts_path], category="brand-impersonation")
            self.assertEqual(len(dash_alerts), 3)

            # Run 2 (1 day later, nothing changed) -> all 3 unchanged, 0 alerts.
            clock[0] += 86400.0
            res2 = run_brandwatch(cfg, notify=True, transport=transport)
            self.assertEqual(res2.summary()["alerts"], 0)
            self.assertEqual(res2.summary()["unchanged"], 3)

            # Run 3 (day 2, benign lookalike deploys phishing kit -> severity rises low -> high) -> 1 alert!
            clock[0] += 86400.0
            mode["asyrafms.com"] = "escalated"
            res3 = run_brandwatch(cfg, notify=True, transport=transport)
            self.assertEqual(res3.summary()["alerts"], 1)
            self.assertEqual(res3.summary()["unchanged"], 2)
            self.assertEqual(res3.alerts[0]["evidence"][0]["domain"], "asyrafms.com")
            self.assertEqual(res3.alerts[0]["severity"], "high")

            # Run 4 (day 3, forced via rescan_days=0) -> all 3 re-alert!
            clock[0] += 86400.0
            res4 = run_brandwatch(cfg, notify=False, rescan_days=0, transport=transport)
            self.assertEqual(res4.summary()["alerts"], 3)
            self.assertEqual(res4.summary()["unchanged"], 0)

            # Run 5 (day 11, >= 7 days since day 3) -> all 3 re-alert automatically!
            clock[0] += 8 * 86400.0
            res5 = run_brandwatch(cfg, notify=False, rescan_days=7, transport=transport)
            self.assertEqual(res5.summary()["alerts"], 3)
            self.assertEqual(res5.summary()["unchanged"], 0)

    def test_policy_dedupe_min_severity_and_kill_switch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            alerts_path = os.path.join(td, "alerts.jsonl")
            kill_path = os.path.join(td, "KILL")
            with open(kill_path, "w", encoding="utf-8") as fh:
                fh.write("stop\n")

            posted: list[str] = []

            def fake_poster(url: str, _body: bytes, _hdrs: dict[str, str], _timeout: float) -> int:
                posted.append(url)
                return 200

            cfg = default_config(
                base_dir=td,
                engine={"state_dir": os.path.join(td, "state")},
                policy={
                    "min_severity": "medium",
                    "dedupe_window_s": 300.0,
                    "kill_switch_file": kill_path,
                },
                brandwatch={
                    "domains": ["asyraafms.com"],
                    "keywords": ["login"],
                    "tlds": ["com", "net"],
                    "max_candidates": 200,
                },
                notify=[
                    {"name": "local-file", "type": "file", "enabled": True, "path": alerts_path, "min_severity": "low"},
                    {
                        "name": "remote-wh",
                        "type": "webhook",
                        "enabled": True,
                        "url": "https://hooks.example.org/adfs",
                        "min_severity": "medium",
                    },
                ],
            )
            clock = [1_797_379_200.0]
            transport = self._make_fake_env(clock_box=clock, phish_severity_mode={})
            shared_policy = Policy(cfg)

            # Run 1: min_severity=medium suppresses the 2 low candidates; 1 high alert emitted.
            # Kill switch is active -> local file receives alert, remote webhook is skipped!
            res1 = run_brandwatch(cfg, notify=True, policy=shared_policy, poster=fake_poster, transport=transport)
            self.assertEqual(res1.summary()["alerts"], 1)
            self.assertEqual(res1.suppressed, 2)
            self.assertFalse(res1.alerts[0]["policy"]["outbound"])
            self.assertEqual(posted, [])
            with open(alerts_path, "r", encoding="utf-8") as fh:
                written = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0]["evidence"][0]["domain"], "asyraafms-login.com")

            # Run 2 (10 s later with rescan_days=0 and shared Policy): Policy dedupe suppresses duplicate!
            clock[0] += 10.0
            res2 = run_brandwatch(
                cfg,
                notify=True,
                rescan_days=0,
                policy=shared_policy,
                poster=fake_poster,
                transport=transport,
            )
            self.assertEqual(res2.summary()["alerts"], 0)
            self.assertEqual(res2.suppressed, 3)

    def test_cli_no_domains_errors_help_and_no_notify_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_no_dom = os.path.join(td, "no_domains.toml")
            with open(cfg_no_dom, "w", encoding="utf-8") as fh:
                fh.write('[engine]\nstate_dir = "./state"\n[[asset]]\nname = "app"\n')

            # No domains configured -> clean error (exit 2).
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["brandwatch", "-c", cfg_no_dom])
            self.assertEqual(rc, 2)
            err_doc = json.loads(err.getvalue())
            self.assertFalse(err_doc["ok"])
            self.assertIn("domains", err_doc["error"].lower())

            # Invalid --max-candidates -> exit 2.
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli_main(["brandwatch", "-c", cfg_no_dom, "--domains", "asyraafms.com", "--max-candidates", "0"])
            self.assertEqual(rc, 2)

            # --help exits 0 and documents brandwatch flags.
            help_out = io.StringIO()
            with contextlib.redirect_stdout(help_out):
                with self.assertRaises(SystemExit) as sysex:
                    cli_main(["brandwatch", "--help"])
            self.assertEqual(sysex.exception.code, 0)
            for flag in ("--domains", "--max-candidates", "--no-notify", "--json", "--rescan-days", "--timeout-s"):
                self.assertIn(flag, help_out.getvalue())

            # --no-notify writes alert JSON lines to stdout and summary JSON to stderr (offline fake Transport).
            cfg_with_dom = os.path.join(td, "with_domains.toml")
            with open(cfg_with_dom, "w", encoding="utf-8") as fh:
                fh.write(
                    '[engine]\nstate_dir = "./state"\n'
                    '[policy]\nmin_severity = "low"\nkill_switch_file = ""\n'
                    '[brandwatch]\ndomains = ["asyraafms.com"]\nkeywords = ["login"]\ntlds = ["com", "net"]\n'
                )

            clock = [1_797_379_200.0]
            fake_transport = self._make_fake_env(clock_box=clock, phish_severity_mode={})
            with mock.patch("adf_sentinel.brandwatch.runner.Transport", return_value=fake_transport):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli_main(["brandwatch", "-c", cfg_with_dom, "--no-notify"])
                self.assertEqual(rc, 0)
                alert_lines = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
                self.assertEqual(len(alert_lines), 3)
                self.assertTrue(all(a["category"] == "brand-impersonation" for a in alert_lines))
                summary_doc = json.loads(err.getvalue())
                self.assertEqual(summary_doc["alerts"], 3)
                self.assertEqual(summary_doc["resolved"], 3)
                self.assertEqual(summary_doc["domains"], ["asyraafms.com"])

                # Normal --json mode prints machine-only JSON summary to stdout, nothing on stderr.
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli_main(["brandwatch", "-c", cfg_with_dom, "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(err.getvalue(), "")
                summary2 = json.loads(out.getvalue())
                self.assertEqual(summary2["unchanged"], 3)
                self.assertEqual(summary2["alerts"], 0)

    def test_runner_rejects_empty_domains_programmatically(self) -> None:
        cfg = default_config()
        with self.assertRaises(BrandwatchError):
            run_brandwatch(cfg, notify=False, transport=Transport(dns_lookup=lambda _h: []))

    def test_corrupted_state_file_is_tolerated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_state = os.path.join(td, "brandwatch.json")
            with open(bad_state, "w", encoding="utf-8") as fh:
                fh.write("{not valid json!!!")
            loaded = load_state(bad_state)
            self.assertEqual(loaded, {"version": 1, "seen": {}, "baseline": {}})


if __name__ == "__main__":
    unittest.main()
