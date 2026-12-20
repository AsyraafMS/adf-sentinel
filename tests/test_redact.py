"""Tests for secret redaction and sanitisation."""

from __future__ import annotations

import unittest

from adf_sentinel.model import MAX_STR, sanitise, sanitise_tree
from adf_sentinel.redact import MARK, redact


class TestRedact(unittest.TestCase):
    def test_query_secret_keys(self) -> None:
        url = "/login?user=alice&password=SuperSecret123&api_key=k_998877&token=abc123&next=/home"
        out = redact(url)
        self.assertIn("user=alice", out)
        self.assertIn("next=/home", out)
        self.assertIn(f"password={MARK}", out)
        self.assertIn(f"api_key={MARK}", out)
        self.assertIn(f"token={MARK}", out)
        self.assertNotIn("SuperSecret123", out)
        self.assertNotIn("k_998877", out)
        self.assertNotIn("abc123", out)

    def test_all_sensitive_key_variants(self) -> None:
        for key in (
            "passwd", "pwd", "secret", "apikey", "access_token", "x-api-key",
            "authorization", "session", "session_id", "jwt", "cookie", "set-cookie",
        ):
            out = redact(f"/api?{key}=hunter2value")
            self.assertNotIn("hunter2value", out, f"failed to redact key={key}")
            self.assertIn(MARK, out, f"missing marker for key={key}")

    def test_bearer_and_basic_headers(self) -> None:
        s1 = redact("Authorization: Bearer eyNotJwtButOpaqueToken12345")
        self.assertIn(f"Bearer {MARK}", s1)
        self.assertNotIn("OpaqueToken12345", s1)

        s2 = redact("Basic dXNlcjpwYXNzMTIz")
        self.assertEqual(s2, f"Basic {MARK}")

    def test_userinfo_in_url(self) -> None:
        out = redact("https://admin:MyP4ssw0rd@internal.local/panel")
        self.assertEqual(out, f"https://admin:{MARK}@internal.local/panel")

    def test_jwt_redaction(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        out = redact(f"/cb?state={jwt}&ok=1")
        self.assertIn("[REDACTED-JWT]", out)
        self.assertNotIn("eyJhbGci", out)
        self.assertIn("ok=1", out)

    def test_long_random_query_value(self) -> None:
        long_val = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY"  # 35 chars (> 32)
        short_val = "normal_short_value_123"
        out = redact(f"/reset?code={long_val}&tab={short_val}")
        self.assertNotIn(long_val, out)
        self.assertIn(f"code={MARK}", out)
        self.assertIn(f"tab={short_val}", out)

    def test_cookie_header_redaction(self) -> None:
        out = redact("Cookie: sid=abc123; prefs=dark")
        self.assertEqual(out, f"Cookie: {MARK}")
        out2 = redact("Set-Cookie: session=xyz; HttpOnly")
        self.assertEqual(out2, f"Set-Cookie: {MARK}")

    def test_benign_text_preserved(self) -> None:
        text = "/api/v1/items?page=2&sort=created_at"
        self.assertEqual(redact(text), text)

    def test_sanitise_strips_control_and_caps_length(self) -> None:
        dirty = "hello\x00\x07\x1b[31m\n\r\u202eworld"
        clean = sanitise(dirty)
        self.assertNotIn("\x00", clean)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\n", clean)
        self.assertNotIn("\u202e", clean)

        long_str = "A" * (MAX_STR + 200)
        capped = sanitise(long_str)
        self.assertEqual(len(capped), MAX_STR)

        tree = sanitise_tree({"a": "x" * 700, "b": ["ok\x00", 1, float("nan")]})
        self.assertEqual(len(tree["a"]), MAX_STR)
        self.assertEqual(tree["b"][0], "ok")
        self.assertIsNone(tree["b"][2])


if __name__ == "__main__":
    unittest.main()
