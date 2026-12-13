"""Unit tests for the vendor-neutral 7-layer OWASP WSTG red-team self-audit runner."""
from __future__ import annotations

import datetime
import unittest

from fetch_metadata import read_fetch_metadata, same_origin_api_policy
from redteam_audit import run_redteam_audit
from security_gateway import SecurityGatewayEvaluator


class TestRedTeamAuditRunner(unittest.TestCase):
    def test_hardened_gateway_passes_all_17_redteam_probes(self) -> None:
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

        findings = run_redteam_audit(hardened_probe)
        self.assertEqual(len(findings), 17)
        failed = [f for f in findings if not f.passed]
        self.assertEqual(failed, [], f"Unexpected failures: {failed}")

    def test_vulnerable_app_is_caught_by_redteam_probes(self) -> None:
        def vulnerable_probe(method: str, path: str, _headers: dict[str, str], _body: bytes | None):
            return 200, {"Server": "uvicorn", "X-Powered-By": "demo"}, b"ok"

        findings = run_redteam_audit(vulnerable_probe)
        failed_ids = {f.check_id for f in findings if not f.passed}
        for must_catch in (
            "HSTS_PRELOAD",
            "NO_SERVER_BANNER",
            "CSP3_STRICT_DIRECTIVES",
            "REPORTING_ENDPOINTS_HTTPS",
            "WCP_X_FORWARDED_PREFIX_400",
            "RFC7239_FORWARDED_421",
            "DOUBLE_SLASH_ADMIN_DENY",
            "DOUBLE_SLASH_FETCH_METADATA_403",
            "OPENAPI_DISABLED_404",
            "RFC9116_SECURITY_TXT_VALID",
        ):
            self.assertIn(must_catch, failed_ids)


if __name__ == "__main__":
    unittest.main()
