"""Unit tests for vendor-neutral 7-layer SaaS defense primitives (stdlib unittest)."""
from __future__ import annotations

import base64
import datetime
import json
import os
import tempfile
import unittest

from security_gateway import (
    JsonDepthTracker,
    SecurityGatewayEvaluator,
    SignedJsonStore,
    SignedJtiRevocationStore,
    StandardWebhookVerifier,
    audit_container_cis_inspect,
    audit_html_external_sri,
    audit_security_txt_rfc9116,
    audit_text_pii_and_opsec,
    build_host_cookie_header,
    compute_sri_hash,
    detect_browser_client_hints_incoherence,
    escape_sql_like,
    export_controls_jsonl,
    is_strictly_global_ip,
    parse_and_scrub_csp_reports,
    read_host_cookie,
    safe_internal_redirect,
    safe_xml_fromstring,
    scrub_csp_report_uri,
    serialize_script_json,
    sign_standard_webhook,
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

    def test_2026_rfc7515_crit_remote_key_and_nested_header_rejected(self) -> None:
        # CVE-2026-32597 (crit bypass), jku/jwk/x5u/x5c remote key SSRF/injection, CVE-2026-102265 nested header DoS
        for bad_hdr in (
            {"alg": "HS256", "typ": "JWT", "crit": ["exp"]},
            {"alg": "HS256", "jku": "https://evil.example.net/jwks.json"},
            {"alg": "HS256", "jwk": {"kty": "oct", "k": "AA"}},
            {"alg": "HS256", "x5u": "https://evil.example.net/cert.pem"},
            {"alg": "HS256", "kid": "../../etc/passwd"},
            {"alg": "HS256", "a": {"b": {"c": 1}}},
        ):
            tok = f"{_b64u(bad_hdr)}.{_b64u({'sub': 'u-1'})}.{'A' * 43}"
            with self.assertRaises(ValueError, msg=f"Should reject {bad_hdr}"):
                validate_strict_jws_structure(tok, expected_alg="HS256")


class TestSubresourceIntegrityAudit(unittest.TestCase):
    def test_compute_sri_hash_and_html_audit(self) -> None:
        h512 = compute_sri_hash(b"body{color:#000}", "sha512")
        self.assertTrue(h512.startswith("sha512-"))
        clean_html = (
            f'<link rel="stylesheet" href="https://cdn.example.net/ui.min.css" integrity="{h512}" crossorigin="anonymous">'
            '<script src="/static/app.js" defer></script>'
            '<script src="https://analytics.example.org/tag.js" async></script>'
        )
        self.assertEqual(audit_html_external_sri(clean_html, dynamic_exempt_hosts=("analytics.example.org",)), [])

        # Missing integrity & crossorigin flagged
        bad_html = '<script src="https://cdn.example.net/lib.js"></script>'
        findings = audit_html_external_sri(bad_html)
        self.assertEqual(len(findings), 2)

        # Weak sha256-only hash flagged
        weak_html = '<link rel="stylesheet" href="https://cdn.example.net/a.css" integrity="sha256-AAAA" crossorigin="anonymous">'
        findings_w = audit_html_external_sri(weak_html)
        self.assertEqual(len(findings_w), 1)


class TestSessionRevocationCookiesAndRedirects(unittest.TestCase):
    def test_multi_worker_signed_jti_revocation_and_expiry(self) -> None:
        clock = [1_700_000_000.0]
        secret = "unit-test-jti-revocation-secret-32b"
        with tempfile.TemporaryDirectory() as td:
            fp = os.path.join(td, "revoked_jti.json")
            worker1 = SignedJtiRevocationStore(secret, fp, now_fn=lambda: clock[0])
            worker2 = SignedJtiRevocationStore(secret, fp, now_fn=lambda: clock[0])
            self.assertFalse(worker1.is_revoked("jti-abc"))
            self.assertTrue(worker1.revoke("jti-abc", clock[0] + 300.0))
            # Worker 2 sees the revocation immediately via signed shared file
            self.assertTrue(worker2.is_revoked("jti-abc"))
            self.assertFalse(worker2.is_revoked("jti-other"))
            # After expiration, entry is automatically pruned
            clock[0] += 305.0
            self.assertFalse(worker2.is_revoked("jti-abc"))

    def test_host_cookie_prefix_and_tossing_priority(self) -> None:
        hdr = build_host_cookie_header("session_id", "tok123", max_age=3600, is_https=True, samesite="Lax")
        self.assertTrue(hdr.startswith("__Host-session_id=tok123;"))
        self.assertIn("Secure", hdr)
        self.assertIn("HttpOnly", hdr)
        self.assertIn("Path=/", hdr)
        self.assertNotIn("Domain=", hdr)
        # __Host- cookie always wins over a tossed legacy cookie
        self.assertEqual(
            read_host_cookie({"session_id": "tossed-attacker", "__Host-session_id": "legit-host"}, "session_id"),
            "legit-host",
        )
        with self.assertRaises(ValueError):
            build_host_cookie_header("session_id", "bad\r\nSet-Cookie: x=1")

    def test_safe_internal_redirect_blocks_open_redirects(self) -> None:
        for bad in (
            "//evil.example.net",
            "/\\evil.example.net",
            "https://evil.example.net/login",
            "javascript:alert(1)",
            "/ok\r\nLocation: https://evil.example.net",
            "",
        ):
            self.assertEqual(safe_internal_redirect(bad), "/", bad)
        self.assertEqual(safe_internal_redirect("/settings/profile?tab=security#2fa"), "/settings/profile?tab=security#2fa")


class TestApi4DosPrimitives(unittest.TestCase):
    def test_hpp_query_param_bomb_400(self) -> None:
        gw = SecurityGatewayEvaluator(allowed_hosts={"app.example.com"}, allowed_origins={"https://app.example.com"})
        qs_bomb = "&".join(f"id={i}" for i in range(45))
        d = gw.evaluate("GET", "/search", qs_bomb, {"Host": "app.example.com"}, "203.0.113.10")
        self.assertFalse(d.allowed)
        self.assertEqual(d.status_code, 400)
        ok = gw.evaluate("GET", "/search", "q=news&page=1&sort=desc", {"Host": "app.example.com"}, "203.0.113.10")
        self.assertTrue(ok.allowed)

    def test_streaming_json_depth_tracker_blocks_deep_nesting_without_string_false_positives(self) -> None:
        # 40-deep JSON split across odd chunk boundaries must trip at >32
        deep = (b'{"a":' * 40) + b'1' + (b'}' * 40)
        tr = JsonDepthTracker(max_depth=32)
        exceeded = False
        for i in range(0, len(deep), 7):
            if tr.feed(deep[i : i + 7]):
                exceeded = True
                break
        self.assertTrue(exceeded)

        # Braces and escaped quotes inside string literals must NOT inflate nesting depth
        text_with_braces = b'{"msg": "' + (b'{{{{[[[\\"' * 20) + b'", "nested": {"ok": true}}'
        tr2 = JsonDepthTracker(max_depth=5)
        for i in range(0, len(text_with_braces), 5):
            self.assertFalse(tr2.feed(text_with_braces[i : i + 5]))

    def test_escape_sql_like_wildcards(self) -> None:
        self.assertEqual(escape_sql_like(r"100%_a\b"), r"100\%\_a\\b")
        self.assertEqual(len(escape_sql_like("a" * 100, max_len=20)), 20)


class TestContainerCisAuditor(unittest.TestCase):
    def test_hardened_container_passes_and_weak_container_flagged(self) -> None:
        good = {
            "Config": {"User": "1000:1000"},
            "HostConfig": {
                "Privileged": False,
                "ReadonlyRootfs": True,
                "CapDrop": ["ALL"],
                "CapAdd": [],
                "SecurityOpt": ["no-new-privileges:true"],
                "PidsLimit": 256,
                "Memory": 1073741824,
                "NetworkMode": "edge_internal",
            },
        }
        self.assertEqual(audit_container_cis_inspect(good, require_non_root=True), [])

        weak = {
            "Config": {"User": ""},
            "HostConfig": {
                "Privileged": True,
                "ReadonlyRootfs": False,
                "CapDrop": [],
                "CapAdd": ["NET_ADMIN"],
                "SecurityOpt": [],
                "PidsLimit": 0,
                "Memory": 0,
                "NetworkMode": "host",
            },
        }
        findings = audit_container_cis_inspect(weak, require_non_root=True)
        self.assertEqual(len(findings), 9)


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

    def test_suffix_allowlist_requires_label_boundary(self) -> None:
        # Regression: suffix "example.com" used to accept "evilexample.com" (registrable by anyone).
        def resolve(_h: str) -> list[str]:
            return ["93.184.216.34"]

        for sfx in ("example.com", ".example.com", "EXAMPLE.COM."):
            _, host, _ = validate_outbound_https_url(
                "https://hooks.example.com/x", allowed_host_suffixes=[sfx], resolver=resolve
            )
            self.assertEqual(host, "hooks.example.com")
            for lookalike in ("https://evilexample.com/x", "https://example.com.evil.net/x", "https://example.com/x"):
                with self.assertRaises(ValueError, msg=f"{lookalike} must not match suffix {sfx!r}"):
                    validate_outbound_https_url(lookalike, allowed_host_suffixes=[sfx], resolver=resolve)

    def test_allowlist_that_normalises_to_nothing_fails_closed(self) -> None:
        # Regression: suffixes such as "." or " " normalised to nothing and switched the whole
        # allowlist off; [""] is what os.environ.get("X", "").split(",") yields when X is unset.
        def resolve(_h: str) -> list[str]:
            return ["93.184.216.34"]

        for bad in (["."], [" "], [""], ["hooks.example.com", ""]):
            for kwargs in ({"allowed_host_suffixes": bad}, {"allowed_exact_hosts": bad}):
                with self.assertRaises(ValueError, msg=f"{kwargs}"):
                    validate_outbound_https_url("https://attacker.example.net/x", resolver=resolve, **kwargs)
        # An explicitly empty allowlist allows nothing; None means "no allowlist".
        for kwargs in ({"allowed_host_suffixes": []}, {"allowed_exact_hosts": set()}):
            with self.assertRaises(ValueError, msg=f"{kwargs}"):
                validate_outbound_https_url("https://attacker.example.net/x", resolver=resolve, **kwargs)
        _, host, _ = validate_outbound_https_url("https://attacker.example.net/x", resolver=resolve)
        self.assertEqual(host, "attacker.example.net")

    def test_transition_addresses_embedding_private_ipv4_rejected(self) -> None:
        # 6to4, Teredo, NAT64 and IPv4-compatible literals can carry a private IPv4 inside IPv6.
        # Fails on interpreters without the CVE-2024-4032 ipaddress fix (they call 2002::/16 global).
        for ip in (
            "2002:a9fe:a9fe::1",                     # 6to4 wrapping 169.254.169.254
            "2002:a00:5::1",                         # 6to4 wrapping 10.0.0.5
            "2001:0:4136:e378:8000:63bf:f5ff:fffa",  # Teredo, client 10.0.0.5
            "64:ff9b::a9fe:a9fe",                    # NAT64 well-known prefix
            "64:ff9b::127.0.0.1",                    # NAT64 loopback
            "64:ff9b:1::a00:5",                      # local-use NAT64
            "::a9fe:a9fe",                           # deprecated IPv4-compatible
            "fd00:ec2::254",                         # AWS IPv6 IMDS ULA
            "fe80::1%eth0",                          # zone-scoped link-local
            "100.64.0.1",                            # CGNAT RFC 6598
            "198.18.0.1",                            # benchmarking RFC 2544
        ):
            self.assertFalse(is_strictly_global_ip(ip), f"Should block {ip}")
        self.assertTrue(is_strictly_global_ip("2606:4700:4700::1111"))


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

    def test_unkeyed_override_headers_and_forwarded_host_poisoning(self) -> None:
        for hdr_name in ("X-Original-URL", "X-Rewrite-URL", "X-Override-URL"):
            d = self.gw.evaluate(
                "GET", "/public", "",
                {"Host": "app.example.com", hdr_name: "/admin"},
                "203.0.113.10",
            )
            self.assertFalse(d.allowed, hdr_name)
            self.assertEqual(d.status_code, 400, hdr_name)
            self.assertEqual(d.reason, "forbidden_routing_override_header", hdr_name)

        for bad_xfh in (
            "evil.example.net",
            "app.example.com, evil.example.net",
            "app.example.com,",
            "evil.example.net:8443",
        ):
            d = self.gw.evaluate(
                "GET", "/", "",
                {"Host": "app.example.com", "X-Forwarded-Host": bad_xfh},
                "203.0.113.10",
            )
            self.assertFalse(d.allowed, bad_xfh)
            self.assertEqual(d.status_code, 421, bad_xfh)
            self.assertEqual(d.reason, "untrusted_forwarded_host", bad_xfh)

        ok = self.gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "X-Forwarded-Host": "app.example.com:443"},
            "203.0.113.10",
        )
        self.assertTrue(ok.allowed)

    def test_http_smuggling_raw_asgi_headers_400_and_431(self) -> None:
        # Duplicate Host headers -> 400
        d_dup = self.gw.evaluate(
            "GET", "/", "",
            [(b"host", b"app.example.com"), (b"host", b"evil.example.net")],
            "203.0.113.10",
        )
        self.assertEqual((d_dup.status_code, d_dup.reason), (400, "duplicate_host_header"))

        # Simultaneous Content-Length + Transfer-Encoding (CL.TE) -> 400
        d_clte = self.gw.evaluate(
            "POST", "/api/items", "",
            [(b"host", b"app.example.com"), (b"content-length", b"12"), (b"transfer-encoding", b"chunked")],
            "203.0.113.10",
        )
        self.assertEqual((d_clte.status_code, d_clte.reason), (400, "http_request_smuggling_cl_te"))

        # Conflicting multiple Content-Length headers -> 400
        d_cl2 = self.gw.evaluate(
            "POST", "/api/items", "",
            [(b"host", b"app.example.com"), (b"content-length", b"4"), (b"content-length", b"8")],
            "203.0.113.10",
        )
        self.assertEqual((d_cl2.status_code, d_cl2.reason), (400, "http_request_smuggling_cl_te"))

        # Non-digit Content-Length -> 400
        d_cl_bad = self.gw.evaluate(
            "POST", "/api/items", "",
            [(b"host", b"app.example.com"), (b"content-length", b"12, 12")],
            "203.0.113.10",
        )
        self.assertEqual((d_cl_bad.status_code, d_cl_bad.reason), (400, "malformed_content_length"))

        # CRLF / NUL inside header value -> 400
        d_crlf = self.gw.evaluate(
            "GET", "/", "",
            [(b"host", b"app.example.com"), (b"x-custom", b"ok\r\nX-Injected: 1")],
            "203.0.113.10",
        )
        self.assertEqual((d_crlf.status_code, d_crlf.reason), (400, "header_crlf_or_nul_injection"))

        # Duplicate X-Forwarded-Host headers with one poisoned -> 421
        d_xfh2 = self.gw.evaluate(
            "GET", "/", "",
            [(b"host", b"app.example.com"), (b"x-forwarded-host", b"app.example.com"), (b"x-forwarded-host", b"evil.example.net")],
            "203.0.113.10",
        )
        self.assertEqual((d_xfh2.status_code, d_xfh2.reason), (421, "untrusted_forwarded_host"))

        # Header count bomb (>100) and single header size bomb (>16KB) -> 431
        too_many = [(b"host", b"app.example.com")] + [(f"x-h-{i}".encode(), b"1") for i in range(105)]
        d_cnt = self.gw.evaluate("GET", "/", "", too_many, "203.0.113.10")
        self.assertEqual((d_cnt.status_code, d_cnt.reason), (431, "header_count_limit_exceeded"))

        d_big = self.gw.evaluate(
            "GET", "/", "",
            [(b"host", b"app.example.com"), (b"x-huge", b"A" * 17_000)],
            "203.0.113.10",
        )
        self.assertEqual((d_big.status_code, d_big.reason), (431, "header_size_limit_exceeded"))

    def test_method_override_headers_400_and_unsafe_verbs_405(self) -> None:
        for hdr_name in ("X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"):
            d = self.gw.evaluate(
                "POST", "/api/account", "",
                {"Host": "app.example.com", "Origin": "https://app.example.com", hdr_name: "DELETE"},
                "203.0.113.10",
            )
            self.assertEqual((d.status_code, d.reason), (400, "forbidden_method_override_header"), hdr_name)

        for bad_verb in ("TRACE", "TRACK", "CONNECT", "DEBUG", "PROPFIND"):
            d = self.gw.evaluate(bad_verb, "/", "", {"Host": "app.example.com"}, "203.0.113.10")
            self.assertEqual((d.status_code, d.reason), (405, "method_not_allowed"), bad_verb)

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

    def test_client_and_subnet_keys_are_canonical(self) -> None:
        g = SecurityGatewayEvaluator
        self.assertEqual(g.client_key("::ffff:203.0.113.7"), "203.0.113.7")
        self.assertEqual(g.subnet_key("::ffff:203.0.113.7"), "203.0.113.0/24")
        self.assertEqual(g.subnet_key("203.0.113.7"), "203.0.113.0/24")
        # Same /48 regardless of where '::' compression lands
        self.assertEqual(g.subnet_key("2001:db8::1"), "2001:db8::/48")
        self.assertEqual(g.subnet_key("2001:db8:0:1::5"), "2001:db8::/48")
        self.assertEqual(g.subnet_key("2001:db8:0:1::5", ipv6_prefix=64), "2001:db8:0:1::/64")
        self.assertEqual(g.subnet_key("unknown"), g.INVALID_CLIENT_KEY)

    def test_client_ip_spellings_with_port_brackets_zone_or_nat64_share_a_key(self) -> None:
        g = SecurityGatewayEvaluator
        for spelling in ("203.0.113.7", " 203.0.113.7 ", "203.0.113.7:51234", "::ffff:203.0.113.7", "64:ff9b::203.0.113.7"):
            self.assertEqual(g.client_key(spelling), "203.0.113.7", spelling)
            self.assertEqual(g.subnet_key(spelling), "203.0.113.0/24", spelling)
        for spelling in ("2001:db8:1:2::1", "[2001:db8:1:2::1]", "[2001:db8:1:2::1]:443", "2001:db8:1:2::1%eth0"):
            self.assertEqual(g.client_key(spelling), "2001:db8:1:2::1", spelling)
            self.assertEqual(g.subnet_key(spelling), "2001:db8:1::/48", spelling)

    def test_unparseable_client_ip_cannot_alias_a_subnet(self) -> None:
        # Regression: an unparseable value was used as-is, so a spoofed client "203.0.113.0/24"
        # got exactly the key of the real /24, and its ban fell on every client in that /24.
        h = {"Host": "app.example.com"}
        for _ in range(4):
            self.gw.evaluate("GET", "/.env", "", h, "203.0.113.0/24")
        self.assertEqual(self.gw.evaluate("GET", "/", "", h, "203.0.113.0/24").reason, "scanner_auto_banned")
        self.assertTrue(self.gw.evaluate("GET", "/", "", h, "203.0.113.5").allowed)

    def test_nat64_clients_do_not_share_one_ban(self) -> None:
        # Behind a stateless translator every IPv4 client arrives inside 64:ff9b::/96, one /48.
        h = {"Host": "app.example.com"}
        for scanner in ("64:ff9b::198.51.100.7", "64:ff9b::203.0.113.9", "64:ff9b::192.0.2.44"):
            for _ in range(4):
                self.gw.evaluate("GET", "/.env", "", h, scanner)
        bystander = self.gw.evaluate("GET", "/", "", h, "64:ff9b::198.18.0.20")
        self.assertTrue(bystander.allowed, bystander)

    def test_invalid_subnet_prefix_rejected_at_construction(self) -> None:
        for kwargs in ({"ipv4_subnet_prefix": 33}, {"ipv4_subnet_prefix": 0}, {"ipv6_subnet_prefix": 129}):
            with self.assertRaises(ValueError, msg=f"{kwargs}"):
                SecurityGatewayEvaluator(allowed_hosts={"app.example.com"}, allowed_origins=set(), **kwargs)

    def test_dual_stack_ipv4_clients_do_not_share_one_ban(self) -> None:
        # Regression: on a [::] listener every IPv4 client arrives as ::ffff:a.b.c.d and the old
        # text split keyed them all as '::ffff' -- three scanners banned every IPv4 user.
        h = {"Host": "app.example.com"}
        scanners = ("::ffff:198.51.100.7", "::ffff:203.0.113.9", "::ffff:192.0.2.44")
        for scanner in scanners:
            for _ in range(4):
                self.gw.evaluate("GET", "/.env", "", h, scanner)
        for scanner in scanners:
            self.assertEqual(self.gw.evaluate("GET", "/", "", h, scanner).reason, "scanner_auto_banned")
        bystander = self.gw.evaluate("GET", "/", "", h, "::ffff:203.0.113.200")
        self.assertTrue(bystander.allowed, bystander)

    def test_subnet_ban_counts_both_ip_spellings(self) -> None:
        h = {"Host": "app.example.com"}
        for scanner in ("::ffff:203.0.113.1", "203.0.113.2"):  # 3 counted hits each -> 6 = subnet limit
            for _ in range(4):
                self.gw.evaluate("GET", "/.env", "", h, scanner)
        self.gw.evaluate("GET", "/.git/config", "", h, "203.0.113.3")  # trips the /24 ban
        self.assertEqual(self.gw.evaluate("GET", "/", "", h, "203.0.113.200").reason, "scanner_auto_banned")
        self.assertTrue(self.gw.evaluate("GET", "/", "", h, "198.51.100.200").allowed)

    def test_expired_ip_ban_does_not_lift_live_subnet_ban(self) -> None:
        # Regression: the old check read `bans[ip] or bans[subnet]`, saw the expired IP ban
        # and deleted BOTH entries, reopening the whole subnet early.
        h = {"Host": "app.example.com"}
        t0 = self.clock[0]
        for _ in range(4):
            self.gw.evaluate("GET", "/.env", "", h, "203.0.113.1")  # IP ban until t0+1800
        self.clock[0] = t0 + 100
        for _ in range(4):
            self.gw.evaluate("GET", "/.env", "", h, "203.0.113.2")
        self.gw.evaluate("GET", "/.env", "", h, "203.0.113.3")  # subnet ban until t0+1900
        self.clock[0] = t0 + 1850
        first = self.gw.evaluate("GET", "/", "", h, "203.0.113.1")
        self.assertEqual(first.reason, "scanner_auto_banned")  # its subnet is still banned
        self.assertEqual(self.gw.evaluate("GET", "/", "", h, "203.0.113.50").reason, "scanner_auto_banned")
        self.clock[0] = t0 + 1901
        self.assertTrue(self.gw.evaluate("GET", "/", "", h, "203.0.113.50").allowed)

    def test_tracking_state_stays_bounded_under_address_rotation(self) -> None:
        gw = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
            max_tracked_keys=100,
            now_fn=lambda: self.clock[0],
        )
        for i in range(2_000):  # a fresh /48 for every probe
            gw.evaluate("GET", "/.env", "", {"Host": "app.example.com"}, f"2001:db8:{i:x}::1")
        self.assertLessEqual(len(gw._ip_hits), 100)
        self.assertLessEqual(len(gw._sub_hits), 100)
        self.assertLessEqual(len(gw._bans), 100)

    def test_live_ban_survives_a_full_ban_table(self) -> None:
        # Regression: the size cap evicted the oldest ban even while it was live, so getting more
        # /48s banned than the table holds lifted an earlier ban. A full table now refuses new bans.
        h = {"Host": "app.example.com"}
        gw = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
            scan_ip_limit=1,
            max_tracked_keys=16,
            now_fn=lambda: self.clock[0],
        )
        for _ in range(2):
            gw.evaluate("GET", "/.env", "", h, "2001:db8:ffff::1")
        self.assertEqual(gw.evaluate("GET", "/", "", h, "2001:db8:ffff::1").reason, "scanner_auto_banned")
        for i in range(40):  # 40 more banned /48s against a 16-entry table
            for _ in range(2):
                gw.evaluate("GET", "/.env", "", h, f"2001:db8:{i:x}::1")
            self.clock[0] += 1
        self.assertEqual(gw.evaluate("GET", "/", "", h, "2001:db8:ffff::1").reason, "scanner_auto_banned")
        self.assertLessEqual(len(gw._bans), 16)
        self.assertGreater(gw.ban_overflows, 0)
        self.clock[0] += 1800  # every ban has expired, so new ones are recorded again
        for _ in range(2):
            gw.evaluate("GET", "/.env", "", h, "2001:db8:eeee::1")
        self.assertEqual(gw.evaluate("GET", "/", "", h, "2001:db8:eeee::1").reason, "scanner_auto_banned")

    def test_mixed_encoding_traversal_400(self) -> None:
        h = {"Host": "app.example.com"}
        for p in (
            "/static/..%2fsecret",
            "/static/.%2e/secret",
            "/static/%2E./secret",
            "/static/..",
            "/api/..;/admin",          # Servlet path-parameter normalisation
            "/files/..%5cwin.ini",     # encoded backslash separator
            "/a/%25252e%25252e/b",     # triple-encoded dots
            "/a/%2500",                # NUL behind a double encoding
        ):
            d = self.gw.evaluate("GET", p, "", h, "203.0.113.10")
            self.assertEqual(d.status_code, 400, p)

    def test_ordinary_paths_are_not_traversal(self) -> None:
        h = {"Host": "app.example.com"}
        for p in ("/files/report..final.pdf", "/discount/50%25off", "/.well-known/security.txt", "/search/%2Fslash", "/a/b/"):
            d = self.gw.evaluate("GET", p, "", h, "203.0.113.10")
            self.assertTrue(d.allowed, p)

    def test_encoded_query_or_fragment_after_dot_dot_is_traversal(self) -> None:
        # A proxy that decodes before forwarding turns `/static/..%3F` into path `/static/..`.
        h = {"Host": "app.example.com"}
        for p in ("/static/..%3F", "/static/..%3fx/secret", "/static/..%23", "/static/..%253F"):
            self.assertEqual(self.gw.evaluate("GET", p, "", h, "203.0.113.10").status_code, 400, p)

    def test_encoded_delimiters_as_data_is_an_explicit_opt_out(self) -> None:
        # Trade-off: '/search/' + encodeURIComponent('../utils') is legitimate page traffic, but a
        # proxy or backend that decodes %2F before resolving would traverse. Strict by default.
        h = {"Host": "app.example.com"}
        legit = ("/search/..%2Futils", "/code/..%5Cwin", "/tags/..%3Bx", "/r/https%253A%252F%252Fa.example%252F..%252Fb")
        for p in legit:
            self.assertEqual(self.gw.evaluate("GET", p, "", h, "203.0.113.10").status_code, 400, p)
        relaxed = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
            path_decode_delimiters=False,
        )
        for p in legit:
            self.assertTrue(relaxed.evaluate("GET", p, "", h, "203.0.113.10").allowed, p)
        for p in ("/static/%2e%2e/secret", "/static/.%2E/secret", "/a/%252e%252e/b", "/api/..;/admin", "/static/..", "/a/%2500"):
            self.assertEqual(relaxed.evaluate("GET", p, "", h, "203.0.113.10").status_code, 400, p)

    def test_scanner_paths_are_matched_after_decoding(self) -> None:
        # Given the raw path, `/%2eenv` must not slip past the `.env` pattern.
        h = {"Host": "app.example.com"}
        for idx, p in enumerate(("/%2eenv", "/%2Egit/config", "/wp%2Dlogin", "/.mcp.json", "/v1/chat/completions")):
            self.assertEqual(self.gw.evaluate("GET", p, "", h, f"198.51.100.{10 + idx}").reason, "exploit_scanner_path", p)

    def test_client_hints_coherence_blocks_spoofed_bots_without_false_positives(self) -> None:
        win_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
        # HeadlessChrome leaked in Sec-CH-UA
        d1 = self.gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "User-Agent": win_ua, "Sec-CH-UA": '"HeadlessChrome";v="131", "Not_A Brand";v="24"'},
            "203.0.113.10",
        )
        self.assertEqual((d1.status_code, d1.reason), (403, "headless_client_hints_brand"))

        # Windows UA contradicting Linux Sec-CH-UA-Platform
        d2 = self.gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "User-Agent": win_ua, "Sec-CH-UA-Platform": '"Linux"'},
            "203.0.113.10",
        )
        self.assertEqual((d2.status_code, d2.reason), (403, "client_hints_platform_mismatch"))

        # Desktop Windows UA claiming mobile ?1
        d3 = self.gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "User-Agent": win_ua, "Sec-CH-UA-Mobile": "?1"},
            "203.0.113.10",
        )
        self.assertEqual((d3.status_code, d3.reason), (403, "client_hints_mobile_mismatch"))

        # Chrome/131 UA contradicting Chromium v="90" in Sec-CH-UA
        d4 = self.gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "User-Agent": win_ua, "Sec-CH-UA": '"Chromium";v="90", "Google Chrome";v="90"'},
            "203.0.113.10",
        )
        self.assertEqual((d4.status_code, d4.reason), (403, "client_hints_version_mismatch"))

        # Coherent Chrome desktop, Firefox (no Sec-CH-UA), and Safari (no Sec-CH-UA) all pass
        for ok_hdrs in (
            {"Host": "app.example.com", "User-Agent": win_ua, "Sec-CH-UA": '"Chromium";v="131", "Google Chrome";v="131"', "Sec-CH-UA-Platform": '"Windows"', "Sec-CH-UA-Mobile": "?0"},
            {"Host": "app.example.com", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"},
            {"Host": "app.example.com", "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1.15"},
        ):
            self.assertTrue(self.gw.evaluate("GET", "/", "", ok_hdrs, "203.0.113.10").allowed, ok_hdrs)
            self.assertIsNone(detect_browser_client_hints_incoherence(ok_hdrs["User-Agent"], ok_hdrs))

    def test_route_tiered_headers(self) -> None:
        h_admin = self.gw.build_security_headers("/admin/users", reporting_endpoint="https://app.example.com/api/security/csp-report")
        self.assertEqual(h_admin["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(h_admin["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", h_admin["Content-Security-Policy"])
        self.assertIn("worker-src 'self'", h_admin["Content-Security-Policy"])
        self.assertIn("manifest-src 'self'", h_admin["Content-Security-Policy"])
        self.assertIn("media-src 'self'", h_admin["Content-Security-Policy"])
        self.assertIn("script-src-attr 'none'", h_admin["Content-Security-Policy"])
        self.assertIn("report-to csp-endpoint", h_admin["Content-Security-Policy"])
        self.assertEqual(h_admin["Reporting-Endpoints"], 'csp-endpoint="https://app.example.com/api/security/csp-report"')
        self.assertIn("no-store", h_admin["Cache-Control"])
        self.assertIn("noindex", h_admin["X-Robots-Tag"])
        h_pub = self.gw.build_security_headers("/pricing")
        self.assertEqual(h_pub["Cross-Origin-Resource-Policy"], "same-site")
        self.assertEqual(h_pub["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", h_pub["Content-Security-Policy"])
        h_api = self.gw.build_security_headers("/api/v1/status")
        self.assertEqual(h_api["Cross-Origin-Resource-Policy"], "cross-origin")
        with self.assertRaises(ValueError):
            self.gw.build_security_headers("/", reporting_endpoint="http://insecure.example.com/csp")


class TestWave8CspJsonLdAndSecurityTxt(unittest.TestCase):
    def test_serialize_script_json_prevents_script_breakout(self) -> None:
        raw = {"name": "</script><script>alert('xss')&1</script>\u2028\u2029"}
        encoded = serialize_script_json(raw)
        for forbidden in ("</script>", "<", ">", "&", "'", "\u2028", "\u2029"):
            self.assertNotIn(forbidden, encoded)
        self.assertEqual(json.loads(encoded), raw)

    def test_parse_and_scrub_csp_reports_v1_v2_and_abuse_guards(self) -> None:
        v1_payload = json.dumps([
            {
                "type": "csp-violation",
                "url": "https://app.example.com/reset?token=secret123#frag",
                "body": {
                    "effectiveDirective": "script-src",
                    "blockedURL": "https://evil.example/a.js?k=secret",
                    "documentURL": "https://app.example.com/reset?token=secret123#frag",
                    "disposition": "enforce",
                },
            }
        ]).encode("utf-8")
        res = parse_and_scrub_csp_reports(v1_payload, "application/reports+json; charset=utf-8")
        self.assertTrue(res.ok)
        self.assertEqual(res.status_code, 204)
        self.assertEqual(len(res.reports), 1)
        self.assertEqual(res.reports[0]["blocked"], "https://evil.example/a.js")
        self.assertEqual(res.reports[0]["document"], "https://app.example.com/reset")
        self.assertNotIn("secret", res.reports[0]["document"])
        self.assertEqual(scrub_csp_report_uri("inline"), "inline")

        v2_payload = json.dumps({
            "csp-report": {
                "violated-directive": "worker-src",
                "blocked-uri": "https://evil.example/sw.js?id=1",
                "document-uri": "https://app.example.com/dashboard?s=1",
            }
        }).encode("utf-8")
        res_v2 = parse_and_scrub_csp_reports(v2_payload, "application/csp-report")
        self.assertTrue(res_v2.ok)
        self.assertEqual(res_v2.reports[0]["directive"], "worker-src")
        self.assertEqual(res_v2.reports[0]["blocked"], "https://evil.example/sw.js")

        # Abuse guards: unsupported media type (415), >16KB (413), deep +json nesting (400)
        self.assertEqual(parse_and_scrub_csp_reports(b"{}", "text/plain").status_code, 415)
        self.assertEqual(parse_and_scrub_csp_reports(b"[" + b"0," * 9000 + b"0]", "application/reports+json").status_code, 413)
        deep = (b'{"a":' * 40) + b"1" + (b"}" * 40)
        res_deep = parse_and_scrub_csp_reports(deep, "application/reports+json")
        self.assertEqual((res_deep.ok, res_deep.status_code, res_deep.reason), (False, 400, "json_depth_exceeded"))

    def test_audit_security_txt_rfc9116(self) -> None:
        now = datetime.datetime(2026, 12, 13, 0, 0, 0, tzinfo=datetime.timezone.utc)
        valid_txt = (
            "Contact: mailto:security@example.com\n"
            "Canonical: https://app.example.com/.well-known/security.txt\n"
            "Policy: https://app.example.com/security-policy\n"
            "Expires: 2027-11-30T23:59:59.000Z\n"
        )
        self.assertEqual(audit_security_txt_rfc9116(valid_txt, now_utc=now), [])

        stale_txt = valid_txt.replace("2027-11-30", "2028-12-31")
        self.assertTrue(any("freshness" in f for f in audit_security_txt_rfc9116(stale_txt, now_utc=now)))

        expired_txt = valid_txt.replace("2027-11-30", "2026-01-01")
        self.assertTrue(any("past" in f for f in audit_security_txt_rfc9116(expired_txt, now_utc=now)))

        bad_txt = "Canonical: http://app.example.com/security.txt\nPolicy: http://app.example.com/p\n"
        findings = audit_security_txt_rfc9116(bad_txt, now_utc=now)
        self.assertGreaterEqual(len(findings), 4)


class TestStandardWebhooksV1ReplayProtection(unittest.TestCase):
    def test_sign_verify_rotation_and_replay_rejection(self) -> None:
        old_sec = "whsec_" + base64.b64encode(b"old-secret-bytes-24-chars").decode("ascii")
        new_sec = "whsec_" + base64.b64encode(b"new-secret-bytes-24-chars").decode("ascii")
        clock = [1_765_000_000.0]
        verifier = StandardWebhookVerifier([new_sec, old_sec], max_skew_sec=300, now_fn=lambda: clock[0])

        body = b'{"event":"subscription.updated","id":"sub_123"}'
        hdrs = sign_standard_webhook(body, old_sec, webhook_id="msg_py_rot_001", timestamp=int(clock[0]))
        hdrs["webhook-signature"] = "v1,invalidSig " + hdrs["webhook-signature"]

        r1 = verifier.verify(body, hdrs)
        self.assertTrue(r1.ok)
        self.assertEqual(r1.reason, "ok")

        # Duplicate webhook-id within tolerance window must be rejected
        clock[0] += 10
        r2 = verifier.verify(body, hdrs)
        self.assertFalse(r2.ok)
        self.assertEqual(r2.reason, "nonce_replayed")

    def test_rejects_expired_tampered_and_malformed_webhooks(self) -> None:
        sec = "raw-utf8-webhook-signing-secret-32b"
        clock = [1_765_000_000.0]
        verifier = StandardWebhookVerifier(sec, max_skew_sec=300, now_fn=lambda: clock[0])
        body = b'{"event":"license.revoked"}'
        hdrs = sign_standard_webhook(body, sec, webhook_id="msg_py_skew_001", timestamp=int(clock[0]))

        # Tampered body
        self.assertEqual(verifier.verify(b'{"event":"license.active"}', hdrs).reason, "signature_mismatch")
        # Stale timestamp (>300s)
        clock[0] += 305
        self.assertEqual(verifier.verify(body, hdrs).reason, "timestamp_out_of_window")
        # Future timestamp (>300s ahead)
        clock[0] = 1_765_000_000.0 - 305
        self.assertEqual(verifier.verify(body, hdrs).reason, "timestamp_out_of_window")
        # Malformed webhook-id
        clock[0] = 1_765_000_000.0
        self.assertEqual(verifier.verify(body, {**hdrs, "webhook-id": "../evil"}).reason, "invalid_webhook_id")


class TestPiiOpsecAndJsonlExport(unittest.TestCase):
    def test_pii_and_opsec_auditor_catches_leaks_without_false_positives(self) -> None:
        clean = "2026-12-13 release notes: 43 live controls verified. Contact security@example.com."
        self.assertEqual(audit_text_pii_and_opsec(clean, forbidden_identifiers=("secret-operator",), allow_emails=("security@example.com",)), [])

        dirty = (
            "Call 010-1234-5678, ID 900101-6123456, card 4111-2222-3333-4444, "
            "mail leak@private.example, op=secret-operator"
        )
        findings = audit_text_pii_and_opsec(dirty, forbidden_identifiers=("secret-operator",), allow_emails=("security@example.com",))
        self.assertTrue(any("kr_mobile_phone" in f for f in findings))
        self.assertTrue(any("kr_resident_or_foreigner_id" in f for f in findings))
        self.assertTrue(any("payment_card_pan" in f for f in findings))
        self.assertTrue(any("email_address" in f for f in findings))
        self.assertIn("opsec_forbidden_identifier_matched", findings)
        # Raw PII values must never be echoed into findings
        for secret_val in ("010-1234-5678", "900101-6123456", "4111-2222-3333-4444", "secret-operator"):
            self.assertFalse(any(secret_val in f for f in findings))

    def test_export_controls_jsonl_roundtrip(self) -> None:
        rows = [{"id": "SEC-L1-01", "layer": "L1"}, {"id": "SEC-L7-05", "layer": "L7"}]
        out = export_controls_jsonl(rows, schema_version="1.9.0")
        parsed = [json.loads(ln) for ln in out.strip().splitlines()]
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["schema_version"], "1.9.0")
        self.assertEqual(parsed[1]["id"], "SEC-L7-05")


class TestWave11RedTeamHardening(unittest.TestCase):
    def test_x_forwarded_prefix_rfc7239_forwarded_badhost_and_double_slash_headers(self) -> None:
        gw = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
        )
        # X-Forwarded-Prefix -> 400
        d_xfp = gw.evaluate("GET", "/", "", {"Host": "app.example.com", "X-Forwarded-Prefix": "/evil"}, "198.51.100.1")
        self.assertEqual((d_xfp.status_code, d_xfp.reason), (400, "forbidden_routing_override_header"))
        # RFC 7239 Forwarded spoofed host -> 421
        d_fwd_bad = gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "Forwarded": 'for=198.51.100.1;host="evil.example";proto=http'},
            "198.51.100.1",
        )
        self.assertEqual((d_fwd_bad.status_code, d_fwd_bad.reason), (421, "untrusted_forwarded_host"))
        # RFC 7239 Forwarded with allowed host -> 200
        d_fwd_ok = gw.evaluate(
            "GET", "/", "",
            {"Host": "app.example.com", "Forwarded": "for=198.51.100.1;host=app.example.com:443;proto=https"},
            "198.51.100.1",
        )
        self.assertTrue(d_fwd_ok.allowed)
        # CVE-2026-48710 BadHost with slash -> 421
        d_bh = gw.evaluate("GET", "/", "", {"Host": "app.example.com/evil"}, "198.51.100.1")
        self.assertEqual((d_bh.status_code, d_bh.reason), (421, "untrusted_host"))
        # Double-slash //admin receives strict DENY, frame-ancestors 'none', same-origin CORP
        h_ds = gw.build_security_headers("//admin/users")
        self.assertEqual(h_ds["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", h_ds["Content-Security-Policy"])
        self.assertEqual(h_ds["Cross-Origin-Resource-Policy"], "same-origin")


if __name__ == "__main__":
    unittest.main()
