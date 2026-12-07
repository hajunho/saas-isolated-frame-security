"""Unit tests for vendor-neutral 7-layer SaaS defense primitives (stdlib unittest)."""
from __future__ import annotations

import base64
import datetime
import json
import os
import tempfile
import unittest

from security_gateway import (
    SecurityGatewayEvaluator,
    SignedJsonStore,
    is_strictly_global_ip,
    safe_xml_fromstring,
    validate_outbound_https_url,
    validate_strict_jws_structure,
)


def _b64u(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).rstrip(b"=").decode("ascii")


class TestStrictJwsValidation(unittest.TestCase):
    def test_valid_hs256_jws_passes(self) -> None:
        tok = f"{_b64u({'alg': 'HS256', 'typ': 'JWT'})}.{_b64u({'sub': 'u-1', 'exp': 9999999999})}.{'A' * 43}"
        hdr = validate_strict_jws_structure(tok, expected_alg="HS256")
        self.assertEqual(hdr["alg"], "HS256")

    def test_jwe_five_segment_bomb_rejected(self) -> None:
        jwe = f"{_b64u({'alg': 'dir', 'enc': 'A256GCM', 'zip': 'DEF'})}.aaa.bbb.ccc.ddd"
        with self.assertRaises(ValueError):
            validate_strict_jws_structure(jwe)

    def test_alg_none_and_mismatch_rejected(self) -> None:
        tok_none = f"{_b64u({'alg': 'none', 'typ': 'JWT'})}.{_b64u({'sub': 'admin'})}.{'A' * 43}"
        with self.assertRaises(ValueError):
            validate_strict_jws_structure(tok_none, expected_alg="HS256")
        tok_rs = f"{_b64u({'alg': 'RS256', 'typ': 'JWT'})}.{_b64u({'sub': 'admin'})}.{'A' * 43}"
        with self.assertRaises(ValueError):
            validate_strict_jws_structure(tok_rs, expected_alg="HS256")

    def test_oversized_token_rejected(self) -> None:
        tok = f"{_b64u({'alg': 'HS256'})}.{'B' * 2100}.{'A' * 43}"
        with self.assertRaises(ValueError):
            validate_strict_jws_structure(tok)


class TestSignedJsonStoreCwe502(unittest.TestCase):
    def test_roundtrip_and_tamper_rejection(self) -> None:
        store = SignedJsonStore("unit-test-hmac-secret-32-bytes-key")
        now_dt = datetime.datetime(2026, 12, 7, 15, 30, 0)
        today_d = datetime.date(2026, 12, 7)
        payload = {"count": 42, "updated_at": now_dt, "day": today_d, "items": ["a", "b"]}

        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "state.json")
            store.write_file(fp, payload)
            loaded = store.read_file(fp)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["count"], 42)
            self.assertEqual(loaded["updated_at"], now_dt)
            self.assertEqual(loaded["day"], today_d)

            # Tamper payload without valid HMAC -> must return None
            with open(fp, encoding="utf-8") as fh:
                raw = json.loads(fh.read())
            raw["body"] = raw["body"].replace("42", "999")
            with open(fp, "w", encoding="utf-8") as fh:
                json.dump(raw, fh)
            self.assertIsNone(store.read_file(fp))

            # Wrong secret must also reject
            other = SignedJsonStore("different-secret-key-32-bytes-0000")
            self.assertIsNone(other.loads(store.dumps(payload)))


class TestSafeXmlGuard(unittest.TestCase):
    def test_clean_rss_parses(self) -> None:
        el = safe_xml_fromstring(b"<rss><channel><title>Example</title></channel></rss>")
        self.assertEqual(el.tag, "rss")

    def test_doctype_and_entity_blocked(self) -> None:
        xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>'
        with self.assertRaises(ValueError):
            safe_xml_fromstring(xxe)

    def test_oversized_xml_blocked(self) -> None:
        with self.assertRaises(ValueError):
            safe_xml_fromstring(b"<a/>" * 500, max_bytes=100)


class TestOutboundSsrfGuard(unittest.TestCase):
    def test_private_metadata_and_mapped_ipv6_rejected(self) -> None:
        for bad_ip in ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.10", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
            self.assertFalse(is_strictly_global_ip(bad_ip), f"Should block {bad_ip}")
        self.assertTrue(is_strictly_global_ip("93.184.216.34"))

    def test_allowlisted_public_https_passes(self) -> None:
        url, host, pinned = validate_outbound_https_url(
            "https://hooks.example.com/v1/notify",
            allowed_exact_hosts={"hooks.example.com"},
            resolver=lambda _h: ["93.184.216.34"],
        )
        self.assertEqual(host, "hooks.example.com")
        self.assertEqual(pinned, "93.184.216.34")
        self.assertTrue(url.startswith("https://"))

    def test_ssrf_pivots_rejected(self) -> None:
        # HTTP scheme blocked
        with self.assertRaises(ValueError):
            validate_outbound_https_url("http://hooks.example.com/v1", allowed_exact_hosts={"hooks.example.com"}, resolver=lambda _h: ["93.184.216.34"])
        # Non-allowlisted host blocked
        with self.assertRaises(ValueError):
            validate_outbound_https_url("https://evil.example.net/hook", allowed_exact_hosts={"hooks.example.com"}, resolver=lambda _h: ["93.184.216.34"])
        # DNS rebinding to cloud metadata IP blocked
        with self.assertRaises(ValueError):
            validate_outbound_https_url("https://hooks.example.com/v1", allowed_exact_hosts={"hooks.example.com"}, resolver=lambda _h: ["93.184.216.34", "169.254.169.254"])
        # Credentials in URL blocked
        with self.assertRaises(ValueError):
            validate_outbound_https_url("https://user:pass@hooks.example.com/v1", allowed_exact_hosts={"hooks.example.com"}, resolver=lambda _h: ["93.184.216.34"])


class TestSecurityGatewayEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = [1_700_000_000.0]
        self.gw = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
            scan_ip_limit=3,
            scan_subnet_limit=6,
            ban_duration_sec=1800,
            now_fn=lambda: self.clock[0],
        )

    def test_host_header_injection_421(self) -> None:
        d = self.gw.evaluate("GET", "/", "", {"Host": "evil.example.net"}, "203.0.113.10")
        self.assertFalse(d.allowed)
        self.assertEqual(d.status_code, 421)

    def test_path_traversal_and_null_byte_400(self) -> None:
        d1 = self.gw.evaluate("GET", "/static/%2e%2e/secret", "", {"Host": "app.example.com"}, "203.0.113.10")
        d2 = self.gw.evaluate("GET", "/search", "q=a\x00b", {"Host": "app.example.com"}, "203.0.113.10")
        self.assertEqual(d1.status_code, 400)
        self.assertEqual(d2.status_code, 400)

    def test_cross_site_csrf_403(self) -> None:
        d = self.gw.evaluate(
            "POST", "/api/account/email", "",
            {"Host": "app.example.com", "Origin": "https://attacker.example.net"},
            "203.0.113.10",
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.status_code, 403)
        ok = self.gw.evaluate(
            "POST", "/api/account/email", "",
            {"Host": "app.example.com", "Origin": "https://app.example.com", "Sec-Fetch-Site": "same-origin"},
            "203.0.113.10",
        )
        self.assertTrue(ok.allowed)

    def test_scanner_auto_ban_and_expiry(self) -> None:
        for _ in range(4):
            d = self.gw.evaluate("GET", "/.env", "", {"Host": "app.example.com"}, "198.51.100.7")
            self.assertEqual(d.status_code, 403)
        # Subsequent normal request from same scanner IP is now auto-banned
        blocked = self.gw.evaluate("GET", "/", "", {"Host": "app.example.com"}, "198.51.100.7")
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason, "scanner_auto_banned")
        # After 30 minutes ban expires cleanly
        self.clock[0] += 1805.0
        unbanned = self.gw.evaluate("GET", "/", "", {"Host": "app.example.com"}, "198.51.100.7")
        self.assertTrue(unbanned.allowed)

    def test_route_tiered_headers(self) -> None:
        h_admin = self.gw.build_security_headers("/admin/users")
        self.assertEqual(h_admin["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertIn("no-store", h_admin["Cache-Control"])
        self.assertIn("noindex", h_admin["X-Robots-Tag"])
        h_pub = self.gw.build_security_headers("/pricing")
        self.assertEqual(h_pub["Cross-Origin-Resource-Policy"], "same-site")
        h_api = self.gw.build_security_headers("/api/v1/status")
        self.assertEqual(h_api["Cross-Origin-Resource-Policy"], "cross-origin")


if __name__ == "__main__":
    unittest.main()
