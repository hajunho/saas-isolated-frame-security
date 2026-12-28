"""Fetch Metadata request policies for the cross-origin isolated frame pattern (stdlib only).

Python mirror of `reference/backend-node/fetchMetadata.js`, plus a pure ASGI middleware so a
FastAPI / Starlette / any ASGI app can enforce one policy per path prefix before routing.

Browsers attach `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` to requests sent to
potentially trustworthy URLs (https, localhost), and page scripts cannot set or change them.
The policies below stop browser-borne cross-site requests: CSRF form posts, XS-Leak probes,
XSSI script includes, cross-site WebSocket hijacking, and rendering the isolated form outside
its frame. They are NOT authentication: non-browser clients send whatever they like and old
browsers send nothing, so keep the Origin check and the single-use frame token.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional

VARY_FETCH_METADATA = "Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest"


@dataclass(frozen=True)
class FetchMetadataDecision:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class FetchContext:
    method: str
    site: str
    mode: str
    dest: str
    origin: str


Policy = Callable[[FetchContext], FetchMetadataDecision]


def _header_map(headers: Any) -> dict[str, str]:
    """Accept a str->str mapping or ASGI-style [(b"name", b"value"), ...] pairs; first value wins."""
    out: dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if isinstance(headers, Mapping) else headers
    for key, value in items:
        if isinstance(key, bytes):
            key = key.decode("latin-1")
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        out.setdefault(str(key).lower(), str(value).strip())
    return out


def read_fetch_metadata(method: Optional[str], headers: Any) -> FetchContext:
    h = _header_map(headers)
    return FetchContext(
        method=(method or "GET").upper(),
        site=h.get("sec-fetch-site", "").lower(),
        mode=h.get("sec-fetch-mode", "").lower(),
        dest=h.get("sec-fetch-dest", "").lower(),
        origin=h.get("origin", "").lower().rstrip("/"),
    )


def _allow(reason: str) -> FetchMetadataDecision:
    return FetchMetadataDecision(True, reason)


def _deny(reason: str) -> FetchMetadataDecision:
    return FetchMetadataDecision(False, reason)


def resource_isolation_policy(allow_same_site: bool = True, allow_cross_site_navigation: bool = True) -> Policy:
    """Parent app pages and APIs: allow same-origin, user-initiated, same-site (configurable) and
    cross-site top-level GET/HEAD navigations; reject every other cross-site request."""

    def policy(r: FetchContext) -> FetchMetadataDecision:
        if not r.site:
            return _allow("no-fetch-metadata")
        if r.site in ("same-origin", "none"):
            return _allow(f"site:{r.site}")
        if r.site == "same-site" and allow_same_site:
            return _allow("site:same-site")
        if (
            allow_cross_site_navigation
            and r.mode == "navigate"
            and r.method in ("GET", "HEAD")
            and r.dest in ("document", "")  # "" = Chromium 76-79 sent no Sec-Fetch-Dest
        ):
            return _allow("cross-site-top-level-navigation")
        return _deny(f"{r.site} {r.mode or '?'}->{r.dest or '?'} {r.method}")

    return policy


def framed_document_policy(allow_missing: bool = True) -> Policy:
    """The isolated form page itself: render only as a GET/HEAD navigation into an <iframe>/<frame>.
    Which parent may frame it is still decided by CSP `frame-ancestors`."""

    def policy(r: FetchContext) -> FetchMetadataDecision:
        if not r.site:
            return _allow("no-fetch-metadata") if allow_missing else _deny("fetch-metadata-required")
        if r.method not in ("GET", "HEAD"):
            return _deny(f"method:{r.method}")
        if r.mode != "navigate":
            return _deny(f"mode:{r.mode or '?'}")
        if r.dest not in ("iframe", "frame"):
            return _deny(f"dest:{r.dest or '?'}")
        return _allow(f"framed:{r.site}")

    return policy


def same_origin_api_policy(allow_missing: bool = True) -> Policy:
    """State-changing endpoints called only by the frame's own fetch() on its own origin."""

    def policy(r: FetchContext) -> FetchMetadataDecision:
        if not r.site:
            return _allow("no-fetch-metadata") if allow_missing else _deny("fetch-metadata-required")
        if r.site != "same-origin":
            return _deny(f"site:{r.site}")
        if r.mode not in ("cors", "same-origin"):
            return _deny(f"mode:{r.mode or '?'}")
        if r.dest and r.dest != "empty":
            return _deny(f"dest:{r.dest}")
        return _allow("same-origin-fetch")

    return policy


def cors_api_policy(allowed_origins: Iterable[str], allow_missing: bool = True) -> Policy:
    """A separate API origin called by the isolated frame with CORS fetch()."""
    allowed = {o.strip().lower().rstrip("/") for o in allowed_origins if o and o.strip()}
    if not allowed:
        raise ValueError("cors_api_policy requires at least one allowed origin.")

    def policy(r: FetchContext) -> FetchMetadataDecision:
        if not r.site:
            if not allow_missing:
                return _deny("fetch-metadata-required")
            return _deny("origin") if r.origin and r.origin not in allowed else _allow("no-fetch-metadata")
        if r.mode != "cors":
            return _deny(f"mode:{r.mode or '?'}")
        if r.dest and r.dest != "empty":
            return _deny(f"dest:{r.dest}")
        if r.origin not in allowed:
            return _deny("origin")
        return _allow(f"cors:{r.site}")

    return policy


def _with_vary(headers: Iterable[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    names: list[str] = []
    out: list[tuple[bytes, bytes]] = []
    for key, value in headers:
        if key.lower() == b"vary":
            names.extend(p.strip() for p in value.decode("latin-1").split(",") if p.strip())
        else:
            out.append((key, value))
    seen = {n.lower() for n in names}
    if "*" not in seen:
        names.extend(n for n in VARY_FETCH_METADATA.split(", ") if n.lower() not in seen)
    out.append((b"vary", ", ".join(names).encode("latin-1")))
    return out


Scope = Mapping[str, Any]
Receive = Callable[[], Awaitable[Mapping[str, Any]]]
Send = Callable[[Mapping[str, Any]], Awaitable[None]]


class FetchMetadataMiddleware:
    """Pure ASGI middleware choosing the policy of the longest matching path prefix.

        app = FetchMetadataMiddleware(app, routes={
            "/form": framed_document_policy(),
            "/api/submit": same_origin_api_policy(),
        }, default=resource_isolation_policy())

    - HTTP: a denied request gets 403 `{"error": "fetch_metadata_rejected"}`. Every response
      gets `Vary: Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest`, so a cache cannot replay an
      allowed response to a cross-site probe that never reaches this check.
    - WebSocket: a denied handshake is closed before accept (the server answers HTTP 403),
      which stops cross-site WebSocket hijacking (`Sec-Fetch-Mode: websocket`).
    - `report_only=True` calls `on_deny` but lets the request through: roll out that way first
      to find legitimate cross-site entry points (payment-gateway return URLs, OAuth
      `form_post` callbacks, SAML ACS) and give them their own route policy before enforcing.
    """

    def __init__(
        self,
        app: Callable[[Scope, Receive, Send], Awaitable[None]],
        routes: Optional[Mapping[str, Policy]] = None,
        default: Optional[Policy] = None,
        on_deny: Optional[Callable[[FetchMetadataDecision, Scope], None]] = None,
        report_only: bool = False,
    ) -> None:
        self.app = app
        self.routes = sorted((routes or {}).items(), key=lambda kv: len(kv[0]), reverse=True)
        self.default = default or resource_isolation_policy()
        self.on_deny = on_deny
        self.report_only = report_only

    def policy_for(self, path: str) -> Policy:
        path = re.sub(r"/{2,}", "/", path)  # `//form` must not fall through to the default policy
        for prefix, policy in self.routes:
            base = prefix.rstrip("/")
            if path == prefix or path == base or path.startswith(base + "/"):
                return policy
        return self.default

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        ctx = read_fetch_metadata(scope.get("method", "GET"), scope.get("headers"))
        decision = self.policy_for(scope.get("path") or "/")(ctx)
        if not decision.allowed and self.on_deny:
            self.on_deny(decision, scope)
        if not decision.allowed and not self.report_only:
            if scope["type"] == "websocket":
                await receive()  # websocket.connect
                await send({"type": "websocket.close", "code": 1008})
                return
            body = json.dumps({"error": "fetch_metadata_rejected"}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"cache-control", b"no-store"),
                        (b"vary", VARY_FETCH_METADATA.encode("latin-1")),
                        (b"content-length", str(len(body)).encode("latin-1")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        if scope["type"] == "websocket":
            await self.app(scope, receive, send)
            return

        async def send_with_vary(message: Mapping[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                message = {**message, "headers": _with_vary(message.get("headers") or [])}
            await send(message)

        await self.app(scope, receive, send_with_vary)
