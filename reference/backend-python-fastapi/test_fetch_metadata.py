"""Unit tests for Fetch Metadata policies and the pure ASGI middleware (stdlib unittest)."""
from __future__ import annotations

import asyncio
import json
import unittest

from fetch_metadata import (
    VARY_FETCH_METADATA,
    FetchMetadataMiddleware,
    cors_api_policy,
    framed_document_policy,
    read_fetch_metadata,
    resource_isolation_policy,
    same_origin_api_policy,
)

SANDBOX_ORIGIN = "https://sandbox.example-secure.net"
ATTACKER = "https://attacker.example.net"


def ctx(method: str, site: str = "", mode: str = "", dest: str = "", **extra: str):
    headers = {k.replace("_", "-"): v for k, v in extra.items()}
    if site:
        headers["sec-fetch-site"] = site
    if mode:
        headers["sec-fetch-mode"] = mode
    if dest:
        headers["sec-fetch-dest"] = dest
    return read_fetch_metadata(method, headers)


# The header sets a browser sends for each way a request can be triggered
# (values confirmed in Chromium, Firefox and WebKit for the demo's flows).
REQ = {
    "legacy_browser": ctx("GET"),
    "typed_url": ctx("GET", "none", "navigate", "document", sec_fetch_user="?1"),
    "cross_site_link": ctx("GET", "cross-site", "navigate", "document"),
    "cross_site_form_post": ctx("POST", "cross-site", "navigate", "document", origin=ATTACKER),
    "cross_site_form_post_into_iframe": ctx("POST", "cross-site", "navigate", "iframe", origin=ATTACKER),
    "cross_site_img": ctx("GET", "cross-site", "no-cors", "image"),
    "cross_site_script": ctx("GET", "cross-site", "no-cors", "script"),
    "cross_site_fetch": ctx("POST", "cross-site", "cors", "empty", origin=ATTACKER),
    "cross_site_no_cors_post": ctx("POST", "cross-site", "no-cors", "empty", origin=ATTACKER),
    "cross_site_iframe": ctx("GET", "cross-site", "navigate", "iframe"),
    "cross_site_object": ctx("GET", "cross-site", "navigate", "object"),
    "cross_site_websocket": ctx("GET", "cross-site", "websocket", "websocket", origin=ATTACKER),
    "same_site_fetch": ctx("POST", "same-site", "cors", "empty", origin="https://blog.example.com"),
    "same_site_iframe": ctx("GET", "same-site", "navigate", "iframe"),
    "same_origin_fetch": ctx("POST", "same-origin", "cors", "empty", origin=SANDBOX_ORIGIN),
    "same_origin_form_post": ctx("POST", "same-origin", "navigate", "document", origin=SANDBOX_ORIGIN),
    "same_origin_iframe_reload": ctx("GET", "same-origin", "navigate", "iframe"),
    "opaque_sandbox_fetch": ctx("POST", "cross-site", "cors", "empty", origin="null"),
}


class PolicyMatrixMixin:
    def assert_matrix(self, policy, expected: dict[str, bool]) -> None:
        for name, want in expected.items():
            got = policy(REQ[name])
            self.assertEqual(got.allowed, want, f"{name}: expected {'allow' if want else 'deny'}, got {got}")  # type: ignore[attr-defined]


class TestFetchMetadataPolicies(PolicyMatrixMixin, unittest.TestCase):
    def test_reads_mapping_and_asgi_header_pairs(self) -> None:
        a = read_fetch_metadata("post", {"Sec-Fetch-Site": "Cross-Site", "Origin": "https://A.example/"})
        self.assertEqual((a.method, a.site, a.origin), ("POST", "cross-site", "https://a.example"))
        b = read_fetch_metadata(None, [(b"sec-fetch-mode", b"cors"), (b"sec-fetch-mode", b"navigate")])
        self.assertEqual((b.method, b.mode, b.site), ("GET", "cors", ""))

    def test_resource_isolation_policy(self) -> None:
        self.assert_matrix(resource_isolation_policy(), {
            "legacy_browser": True,
            "typed_url": True,
            "cross_site_link": True,
            "same_site_fetch": True,
            "same_origin_fetch": True,
            "same_origin_form_post": True,
            "cross_site_form_post": False,      # CSRF
            "cross_site_img": False,            # XS-Leak probe
            "cross_site_script": False,         # XSSI
            "cross_site_fetch": False,
            "cross_site_no_cors_post": False,
            "cross_site_iframe": False,         # framing (CSP frame-ancestors is the primary control)
            "cross_site_object": False,
            "cross_site_websocket": False,      # cross-site WebSocket hijacking
        })
        self.assert_matrix(resource_isolation_policy(allow_same_site=False), {"same_site_fetch": False})
        self.assert_matrix(resource_isolation_policy(allow_cross_site_navigation=False), {"cross_site_link": False})

    def test_framed_document_policy(self) -> None:
        self.assert_matrix(framed_document_policy(), {
            "cross_site_iframe": True,
            "same_site_iframe": True,
            "same_origin_iframe_reload": True,
            "legacy_browser": True,
            "typed_url": False,                 # opened top-level
            "cross_site_link": False,
            "cross_site_object": False,
            "cross_site_form_post_into_iframe": False,
            "cross_site_fetch": False,
            "same_origin_fetch": False,
        })
        self.assert_matrix(framed_document_policy(allow_missing=False), {"legacy_browser": False})

    def test_same_origin_api_policy(self) -> None:
        self.assert_matrix(same_origin_api_policy(), {
            "same_origin_fetch": True,
            "legacy_browser": True,
            "same_site_fetch": False,           # a sibling subdomain is not the sandbox
            "cross_site_fetch": False,
            "cross_site_form_post": False,
            "cross_site_form_post_into_iframe": False,
            "cross_site_no_cors_post": False,
            "same_origin_form_post": False,     # navigation, not fetch()
            "opaque_sandbox_fetch": False,      # iframe sandbox without allow-same-origin
        })
        self.assert_matrix(same_origin_api_policy(allow_missing=False), {"legacy_browser": False})

    def test_cors_api_policy(self) -> None:
        policy = cors_api_policy([SANDBOX_ORIGIN + "/"])
        self.assertTrue(policy(ctx("POST", "cross-site", "cors", "empty", origin=SANDBOX_ORIGIN)).allowed)
        self.assertFalse(policy(REQ["cross_site_fetch"]).allowed)
        self.assertFalse(policy(REQ["opaque_sandbox_fetch"]).allowed)
        self.assertFalse(policy(ctx("POST", "cross-site", "no-cors", "empty", origin=SANDBOX_ORIGIN)).allowed)
        self.assertFalse(policy(ctx("POST", "cross-site", "navigate", "document", origin=SANDBOX_ORIGIN)).allowed)
        self.assertTrue(policy(ctx("POST")).allowed)
        self.assertFalse(policy(ctx("POST", origin=ATTACKER)).allowed)
        with self.assertRaises(ValueError):
            cors_api_policy([])


def _scope(path: str, headers: dict[str, str], method: str = "GET", kind: str = "http") -> dict:
    scope = {
        "type": kind,
        "path": path,
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
    }
    if kind == "http":
        scope["method"] = method
    return scope


def _run(app, scope) -> tuple[list[dict], list[str]]:
    sent: list[dict] = []
    calls: list[str] = []

    async def receive():
        return {"type": "websocket.connect"} if scope["type"] == "websocket" else {"type": "http.request", "body": b""}

    async def send(message):
        sent.append(message)

    async def inner(sc, rc, sd):
        calls.append(sc["type"])
        if sc["type"] == "http":
            await sd({"type": "http.response.start", "status": 200, "headers": [(b"vary", b"Accept-Encoding")]})
            await sd({"type": "http.response.body", "body": b"ok"})

    asyncio.run(FetchMetadataMiddleware(inner, **app)(scope, receive, send))
    return sent, calls


class TestFetchMetadataMiddleware(unittest.TestCase):
    ROUTES = {
        "routes": {"/form": framed_document_policy(), "/api/submit": same_origin_api_policy()},
        "default": resource_isolation_policy(allow_same_site=False),
    }
    TOP_LEVEL = {"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}

    def test_denied_request_gets_generic_403_and_app_is_not_called(self) -> None:
        sent, calls = _run(self.ROUTES, _scope("/form", self.TOP_LEVEL))
        self.assertEqual(calls, [])
        self.assertEqual(sent[0]["status"], 403)
        hdrs = dict(sent[0]["headers"])
        self.assertEqual(hdrs[b"vary"], VARY_FETCH_METADATA.encode())
        self.assertEqual(hdrs[b"cache-control"], b"no-store")
        self.assertEqual(json.loads(sent[1]["body"]), {"error": "fetch_metadata_rejected"})

    def test_allowed_request_passes_with_vary_merged(self) -> None:
        frame_load = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}
        sent, calls = _run(self.ROUTES, _scope("/form", frame_load))
        self.assertEqual(calls, ["http"])
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(dict(sent[0]["headers"])[b"vary"], b"Accept-Encoding, " + VARY_FETCH_METADATA.encode())

    def test_longest_prefix_routing(self) -> None:
        mw = FetchMetadataMiddleware(lambda *_: None, **self.ROUTES)
        self.assertIs(mw.policy_for("/api/submit"), self.ROUTES["routes"]["/api/submit"])
        self.assertIs(mw.policy_for("/form/step2"), self.ROUTES["routes"]["/form"])
        self.assertIs(mw.policy_for("//form"), self.ROUTES["routes"]["/form"])
        self.assertIs(mw.policy_for("/api//submit"), self.ROUTES["routes"]["/api/submit"])
        self.assertIs(mw.policy_for("/formula"), self.ROUTES["default"])  # no partial-segment match
        # top-level visit to an unrelated page falls back to the default policy and passes
        _, calls = _run(self.ROUTES, _scope("/formula", self.TOP_LEVEL))
        self.assertEqual(calls, ["http"])

    def test_cross_site_websocket_closed_before_accept(self) -> None:
        cswsh = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "websocket", "Sec-Fetch-Dest": "websocket", "Origin": ATTACKER}
        sent, calls = _run(self.ROUTES, _scope("/ws", cswsh, kind="websocket"))
        self.assertEqual(calls, [])
        self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}])
        same = {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "websocket", "Sec-Fetch-Dest": "websocket"}
        _, calls = _run(self.ROUTES, _scope("/ws", same, kind="websocket"))
        self.assertEqual(calls, ["websocket"])

    def test_report_only_logs_but_passes(self) -> None:
        seen: list[str] = []
        opts = {**self.ROUTES, "report_only": True, "on_deny": lambda d, _s: seen.append(d.reason)}
        sent, calls = _run(opts, _scope("/form", self.TOP_LEVEL))
        self.assertEqual(calls, ["http"])
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(seen, ["dest:document"])

    def test_lifespan_scope_passes_through(self) -> None:
        _, calls = _run(self.ROUTES, {"type": "lifespan"})
        self.assertEqual(calls, ["lifespan"])


if __name__ == "__main__":
    unittest.main()
