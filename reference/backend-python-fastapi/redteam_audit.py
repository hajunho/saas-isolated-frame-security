"""Vendor-Neutral 7-Layer OWASP WSTG Automated Red-Team Self-Audit Suite (Python 3.10+ Stdlib).

Run non-destructive security regression probes against your own SaaS staging/production
origin (or pass a custom `probe_fn` for deterministic CI unit testing):

    python redteam_audit.py --base-url https://staging.example.com

It sends GET and TRACE requests, and two empty `POST /`.
"""
from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Mapping, Optional

from security_gateway import audit_security_txt_rfc9116

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ProbeFn = Callable[[str, str, dict[str, str], Optional[bytes]], tuple[int, dict[str, str], bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_urllib_probe(base_url: str, timeout: float = 10.0) -> ProbeFn:
    opener = urllib.request.build_opener(_NoRedirect())
    base = base_url.rstrip("/")

    def _probe(method: str, path: str, headers: dict[str, str], body: Optional[bytes]) -> tuple[int, dict[str, str], bytes]:
        hdrs = {"User-Agent": DEFAULT_UA, **headers}
        req = urllib.request.Request(base + path, data=body, method=method, headers=hdrs)
        try:
            resp = opener.open(req, timeout=timeout)
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(65536)
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(65536)

    return _probe


@dataclass(frozen=True)
class RedTeamFinding:
    layer: str
    check_id: str
    passed: bool
    detail: str


def run_redteam_audit(
    probe_fn: ProbeFn,
    admin_path: str = "/admin",
    sensitive_api_path: str = "/api/admin/status",
    require_reporting_endpoints: bool = True,
) -> list[RedTeamFinding]:
    """Execute a 17-check non-destructive OWASP WSTG red-team matrix across Layers 1-7."""
    out: list[RedTeamFinding] = []

    def rec(layer: str, cid: str, ok: bool, detail: str) -> None:
        out.append(RedTeamFinding(layer, cid, bool(ok), detail))

    def norm_h(h: Mapping[str, str]) -> dict[str, str]:
        return {k.lower(): v for k, v in h.items()}

    # L1 / L4: Baseline security headers & no server banner
    root = probe_fn("GET", "/", {}, None)
    st, raw_h, _ = root
    h = norm_h(raw_h)
    hsts = h.get("strict-transport-security", "")
    csp = h.get("content-security-policy", "")
    # ASVS 5.0 3.4.1. `preload` is optional and not recommended by default: https://hstspreload.org/#opt-in
    max_age = re.search(r'(?i)\bmax-age\s*=\s*"?([0-9]+)', hsts)
    rec("L1", "HSTS_MIN_ONE_YEAR", st == 200 and max_age is not None and int(max_age[1]) >= 31_536_000, f"status={st} hsts={hsts[:64]}")
    rec("L4", "NO_SERVER_BANNER", "uvicorn" not in h.get("server", "").lower() and "x-powered-by" not in h, f"server={h.get('server', '')}")
    rec(
        "L4",
        "CSP3_STRICT_DIRECTIVES",
        "object-src 'none'" in csp and "base-uri 'self'" in csp and "form-action 'self'" in csp,
        f"csp_len={len(csp)}",
    )
    if require_reporting_endpoints:
        rec(
            "L4",
            "REPORTING_ENDPOINTS_HTTPS",
            '="https://' in h.get("reporting-endpoints", "") and "report-to " in csp,
            f"reporting={h.get('reporting-endpoints', '')[:64]}",
        )

    # L3: Routing & Method Override, RFC 7239 Forwarded, XST, Traversal, HPP, Client-Hints
    # Two answers are safe: the app refuses the header, or a proxy removed it on the way (as
    # templates/nginx and templates/caddy do) and the answer is the same as without it. A server
    # that obeys it answers as for the other page or method, or repeats our marker. This only judges
    # what the answer shows: a host that ends up in a password-reset mail, say, still passes.
    api = probe_fn("GET", sensitive_api_path, {}, None)
    for method, hdr_k, hdr_v, obeyed, marker, refusal, cid in (
        ("GET", "X-Original-URL", sensitive_api_path, api, "", 400, "WCP_X_ORIGINAL_URL_400"),
        ("GET", "X-Forwarded-Prefix", "/redteam-prefix", None, "redteam-prefix", 400, "WCP_X_FORWARDED_PREFIX_400"),
        # POST, because most frameworks apply an override to nothing else
        ("POST", "X-HTTP-Method-Override", "GET", root, "", 400, "METHOD_OVERRIDE_400"),
        ("GET", "Forwarded", "for=198.51.100.1;host=redteam.example;proto=http", None, "redteam.example", 421, "RFC7239_FORWARDED_421"),
    ):
        plain = root if method == "GET" else probe_fn(method, "/", {}, None)
        s, hh, body = probe_fn(method, "/", {hdr_k: hdr_v}, None)
        followed = obeyed is not None and (s, body) == (obeyed[0], obeyed[2]) and body != plain[2]
        reflected = bool(marker) and marker in f"{hh}{body.decode('utf-8', 'replace')}"
        ignored = s == plain[0] and not followed and not reflected
        rec("L3", cid, s == refusal or ignored, f"status={s} without={plain[0]} followed={followed} reflected={reflected}")

    s_tr, _, _ = probe_fn("TRACE", "/", {}, None)
    rec("L3", "XST_TRACE_405", s_tr in (403, 405), f"status={s_tr}")

    s_pt, _, _ = probe_fn("GET", "/static/..%2f..%2fetc/passwd", {}, None)
    rec("L3", "ENCODED_TRAVERSAL_400", s_pt in (400, 403), f"status={s_pt}")

    s_hpp, _, _ = probe_fn("GET", "/?" + "&".join(f"p={i}" for i in range(45)), {}, None)
    rec("L3", "HPP_QUERY_BOMB_400", s_hpp == 400, f"status={s_hpp}")

    s_ch, _, _ = probe_fn("GET", "/", {"Sec-CH-UA": '"HeadlessChrome";v="131"'}, None)
    rec("L3", "CLIENT_HINTS_HEADLESS_403", s_ch == 403, f"status={s_ch}")

    # L4 / L5: Admin Zero-Framing, Double-Slash Normalization, Fetch Metadata, Auth Gate
    s_adm, raw_ha, _ = probe_fn("GET", "/" + admin_path, {}, None)
    ha = norm_h(raw_ha)
    rec(
        "L4",
        "DOUBLE_SLASH_ADMIN_DENY",
        ha.get("x-frame-options", "").upper() == "DENY"
        and "frame-ancestors 'none'" in ha.get("content-security-policy", "")
        and ha.get("cross-origin-resource-policy", "").lower() == "same-origin",
        f"status={s_adm} xfo={ha.get('x-frame-options', '')}",
    )

    s_fm, raw_hfm, _ = probe_fn("GET", "/" + sensitive_api_path, {"Sec-Fetch-Site": "cross-site"}, None)
    hfm = norm_h(raw_hfm)
    rec(
        "L4",
        "DOUBLE_SLASH_FETCH_METADATA_403",
        s_fm == 403 and "sec-fetch-site" in hfm.get("vary", "").lower(),
        f"status={s_fm}",
    )

    rec("L5", "SENSITIVE_API_UNAUTH_REJECTED", api[0] in (401, 403), f"status={api[0]}")

    # L7: Disabled OpenAPI & RFC 9116 security.txt
    s_doc, _, _ = probe_fn("GET", "/openapi.json", {}, None)
    rec("L7", "OPENAPI_DISABLED_404", s_doc in (403, 404), f"status={s_doc}")

    s_st, _, b_st = probe_fn("GET", "/.well-known/security.txt", {}, None)
    st_findings = audit_security_txt_rfc9116(b_st.decode("utf-8", "replace")) if s_st == 200 else ["missing_security_txt"]
    rec("L7", "RFC9116_SECURITY_TXT_VALID", s_st == 200 and not st_findings, f"status={s_st} issues={len(st_findings)}")

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="7-Layer OWASP WSTG Automated Red-Team Self-Audit")
    ap.add_argument("--base-url", required=True, help="Target HTTPS origin (e.g. https://staging.example.com)")
    ap.add_argument("--admin-path", default="/admin")
    ap.add_argument("--sensitive-api", default="/api/admin/status")
    args = ap.parse_args()

    findings = run_redteam_audit(
        make_urllib_probe(args.base_url),
        admin_path=args.admin_path,
        sensitive_api_path=args.sensitive_api,
    )
    passed = sum(1 for f in findings if f.passed)
    for f in findings:
        print(f"[{'PASS' if f.passed else 'FAIL'}] [{f.layer}] {f.check_id:32s} | {f.detail}")
    print(f"Summary: {passed}/{len(findings)} checks passed")
    return 0 if passed == len(findings) else 1


if __name__ == "__main__":
    sys.exit(main())
