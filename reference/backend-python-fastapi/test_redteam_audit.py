"""Unit tests for the vendor-neutral 7-layer OWASP WSTG red-team self-audit runner."""
from __future__ import annotations

import datetime
import unittest

from fetch_metadata import read_fetch_metadata, same_origin_api_policy
from redteam_audit import ProbeFn, run_redteam_audit
from security_gateway import SecurityGatewayEvaluator


class TestRedTeamAuditRunner(unittest.TestCase):
    def _hardened_probe(self) -> ProbeFn:
        gw = SecurityGatewayEvaluator(
            allowed_hosts={"app.example.com"},
            allowed_origins={"https://app.example.com"},
        )
        fm_policy = same_origin_api_policy()
        valid_exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=180)).strftime(
            "%Y-%m-%dT23:59:59.000Z"
        )
        sec_txt = (
            "Contact: mailto:security@example.com\n"
            "Canonical: https://app.example.com/.well-known/security.txt\n"
            "Policy: https://app.example.com/security\n"
            f"Expires: {valid_exp}\n"
        ).encode("utf-8")

        def hardened_probe(method: str, path: str, headers: dict[str, str], _body: bytes | None):
            p_only, _, qs = path.partition("?")
            req_hdrs = {"Host": "app.example.com", **headers}
            sec_h = gw.build_security_headers(
                p_only, reporting_endpoint="https://app.example.com/api/security/csp-report"
            )
            dec = gw.evaluate(method, p_only, qs, req_hdrs, "198.51.100.10")
            if not dec.allowed:
                return dec.status_code, sec_h, dec.reason.encode("utf-8")
            norm_p = gw._MULTI_SLASH_RX.sub("/", p_only)
            if norm_p.startswith("/api/admin"):
                fm = fm_policy(read_fetch_metadata(method, req_hdrs))
                sec_h["Vary"] = "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site"
                if not fm.allowed:
                    return 403, sec_h, b"forbidden"
                return 401, sec_h, b"unauthorized"
            if norm_p == "/openapi.json":
                return 404, sec_h, b"not found"
            if norm_p == "/.well-known/security.txt":
                return 200, sec_h, sec_txt
            return 200, sec_h, b"ok"

        return hardened_probe

    def _assert_all_17_pass(self, probe: ProbeFn) -> None:
        findings = run_redteam_audit(probe)
        self.assertEqual(len(findings), 17)
        failed = [f for f in findings if not f.passed]
        self.assertEqual(failed, [], f"Unexpected failures: {failed}")

    def test_hardened_gateway_passes_all_17_redteam_probes(self) -> None:
        self._assert_all_17_pass(self._hardened_probe())

    def test_gateway_behind_a_proxy_that_strips_override_headers_passes(self) -> None:
        # Regression: templates/nginx and templates/caddy delete these headers, so `/` answered 200
        # and a correct deployment of this repository failed 4 of its own 17 checks.
        app = self._hardened_probe()
        stripped = {"x-original-url", "x-forwarded-prefix", "x-http-method-override", "forwarded"}

        def through_proxy(method: str, path: str, headers: dict[str, str], body: bytes | None):
            return app(method, path, {k: v for k, v in headers.items() if k.lower() not in stripped}, body)

        self._assert_all_17_pass(through_proxy)

    def test_hsts_needs_one_year_but_not_preload(self) -> None:
        # Regression: the check failed every site that follows https://hstspreload.org/#opt-in
        for value, expected in (
            ("max-age=31536000", True),
            ("max-age=63072000; includeSubDomains; preload", True),
            ('includeSubDomains; Max-Age="31536000"', True),
            ("max-age=300; includeSubDomains; preload", False),
            ("max-age=0", False),
            ("", False),
        ):
            finding = run_redteam_audit(lambda *_a, v=value: (200, {"Strict-Transport-Security": v}, b""))[0]
            self.assertEqual((finding.check_id, finding.passed), ("HSTS_MIN_ONE_YEAR", expected), value)

    def test_servers_that_obey_an_override_header_fail_whatever_they_answer(self) -> None:
        # Regression: a single-page app answers unknown pages like `/`, a login wall answers `/` with
        # the status of the API, and most frameworks apply a method override to POST only.
        def app(obeys_url=False, override_on=(), root=200, post=(405, b"")) -> ProbeFn:
            def probe(method: str, path: str, headers: dict[str, str], _body: bytes | None):
                if obeys_url:
                    path = headers.get("X-Original-URL", path)
                if method in override_on:
                    method = headers.get("X-HTTP-Method-Override", method)
                if path.startswith("/api/"):
                    return 401, {}, b'{"error":"login"}'
                return (root, {}, b"<div id=root></div>") if method == "GET" else (post[0], {}, post[1])

            return probe

        for config, url_ok, method_ok in (
            ({}, True, True),
            ({"root": 401}, True, True),
            ({"post": (200, b"saved")}, True, True),
            ({"obeys_url": True}, False, True),
            ({"obeys_url": True, "root": 401}, False, True),
            ({"override_on": ("POST",)}, True, False),
            ({"override_on": ("GET", "POST")}, True, False),
            ({"override_on": ("POST",), "post": (200, b"saved")}, True, False),
        ):
            passed = {f.check_id: f.passed for f in run_redteam_audit(app(**config))}
            self.assertEqual((passed["WCP_X_ORIGINAL_URL_400"], passed["METHOD_OVERRIDE_400"]), (url_ok, method_ok), config)

    def test_vulnerable_app_is_caught_by_redteam_probes(self) -> None:
        def vulnerable_probe(method: str, path: str, headers: dict[str, str], _body: bytes | None):
            banner = {"Server": "uvicorn", "X-Powered-By": "demo"}
            if "X-Original-URL" in headers:
                return 404, banner, b"not found"
            if "X-HTTP-Method-Override" in headers:
                return 405, banner, b"method not allowed"
            if "Forwarded" in headers:  # absolute links built from the client's host
                return 200, {**banner, "Link": "<https://redteam.example/>; rel=canonical"}, b"ok"
            return 200, banner, f'<a href="{headers.get("X-Forwarded-Prefix", "")}/login">'.encode()

        findings = run_redteam_audit(vulnerable_probe)
        failed_ids = {f.check_id for f in findings if not f.passed}
        for must_catch in (
            "HSTS_MIN_ONE_YEAR",
            "NO_SERVER_BANNER",
            "CSP3_STRICT_DIRECTIVES",
            "REPORTING_ENDPOINTS_HTTPS",
            "WCP_X_ORIGINAL_URL_400",
            "WCP_X_FORWARDED_PREFIX_400",
            "METHOD_OVERRIDE_400",
            "RFC7239_FORWARDED_421",
            "DOUBLE_SLASH_ADMIN_DENY",
            "DOUBLE_SLASH_FETCH_METADATA_403",
            "OPENAPI_DISABLED_404",
            "RFC9116_SECURITY_TXT_VALID",
        ):
            self.assertIn(must_catch, failed_ids)


if __name__ == "__main__":
    unittest.main()
