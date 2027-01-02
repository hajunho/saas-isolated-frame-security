"""Vendor-Neutral 7-Layer SaaS Defense-in-Depth Reference Primitives (Python 3.10+ Stdlib Only).

Zero external dependencies so any FastAPI / Starlette / ASGI / Python backend can
adopt, audit, and unit-test these patterns directly:

1. Strict 3-Segment JWS Pre-Validation (mitigates CVE-2024-33664 JWE bombs & alg confusion)
2. CWE-502 Zero-Pickle HMAC-SHA256 Signed JSON Store (atomic os.replace + constant-time verify)
3. Safe XML Parser Guard (mitigates XXE & Billion Laughs entity expansion)
4. Outbound HTTPS SSRF 5-Layer Validator (HTTPS/443, host allowlist, strict global IP check,
   anti-IPv4-mapped-IPv6 bypass, ready for socket DNS pinning)
5. Pure ASGI Security Gateway Evaluator (Trusted Host 421, Path Traversal/Null-byte 400,
   Cross-Site Origin/Sec-Fetch-Site CSRF 403, Exploit Scanner IP & /24 30-min Auto-Ban,
   and 2026 Route-Tiered HTTP Security Headers)
"""
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import hmac
from html.parser import HTMLParser
import ipaddress
import itertools
import json
import os
import re
import secrets
import socket
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, Mapping, Optional, Sequence
from urllib.parse import unquote, urlsplit, urlunsplit
from xml.parsers import expat

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt


# ---------------------------------------------------------------------------
# 1. Strict 3-Segment JWS Pre-Validation (CVE-2024-33663 / 33664 Defense)
# ---------------------------------------------------------------------------
_JWT_STRICT_RX = re.compile(r"^[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,1400}\.[A-Za-z0-9_-]{16,512}$")
_JWT_DEFAULT_HEADER_KEYS = frozenset(("alg", "typ"))
_SRI_HASH_RX = re.compile(r"^(?:sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)$")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def validate_strict_jws_structure(
    token: str,
    expected_alg: str = "HS256",
    max_bytes: int = 2048,
    allowed_header_keys: Iterable[str] = _JWT_DEFAULT_HEADER_KEYS,
    expected_typ: Optional[str] = "JWT",
) -> dict:
    """Validate JWS size, 3-segment structure, flat JSON header, and RFC 7515 header allowlist BEFORE verification.

    Blocks:
    - Oversized token CPU/memory exhaustion (> max_bytes)
    - 5-segment JWE compression bombs (CVE-2024-33664)
    - Deeply nested JSON header RecursionError DoS (CVE-2026-102265)
    - Unknown RFC 7515 `crit` extensions (CVE-2026-32597) & remote key injection (`jku`/`jwk`/`x5u`/`x5c`)
    - `alg: none` and asymmetric/symmetric key confusion (CVE-2024-33663 / CVE-2026-102268)
    """
    if not isinstance(token, str) or not token or len(token) > max_bytes:
        raise ValueError("Invalid or oversized JWT token.")
    if not _JWT_STRICT_RX.fullmatch(token):
        raise ValueError("Token is not a strict 3-segment base64url JWS.")
    header_seg = token.split(".", 1)[0]
    try:
        raw_hdr = _b64url_decode(header_seg)
    except Exception as exc:
        raise ValueError("Malformed JWT header encoding.") from exc
    if not raw_hdr or len(raw_hdr) > 256 or raw_hdr.count(b"{") != 1 or raw_hdr.count(b"}") != 1 or b"[" in raw_hdr:
        raise ValueError("Nested or oversized JWT header rejected (CVE-2026-102265 guard).")
    try:
        header = json.loads(raw_hdr.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Malformed JWT header.") from exc
    if not isinstance(header, dict):
        raise ValueError("JWT header must be a JSON object.")
    if "zip" in header or "enc" in header:
        raise ValueError("Encrypted/compressed JWE headers are not permitted.")
    allowed_keys = set(allowed_header_keys)
    extra = set(header.keys()) - allowed_keys
    if extra:
        raise ValueError(f"Forbidden or unrecognized JWT header parameter(s): {sorted(extra)}.")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg != expected_alg:
        raise ValueError(f"Rejected JWT algorithm: expected {expected_alg}.")
    typ = header.get("typ")
    if expected_typ is not None and typ is not None and typ != expected_typ:
        raise ValueError(f"Rejected JWT typ: expected {expected_typ}.")
    for k, v in header.items():
        if not isinstance(v, str) or len(v) > 64:
            raise ValueError(f"JWT header '{k}' must be a short scalar string.")
    return header


def compute_sri_hash(data: bytes, algorithm: str = "sha512") -> str:
    """Compute a W3C Subresource Integrity (SRI) digest (`sha384-...` or `sha512-...`)."""
    alg = algorithm.lower().strip()
    if alg not in ("sha384", "sha512"):
        raise ValueError("Use 'sha384' or 'sha512' for W3C Subresource Integrity.")
    digest = hashlib.new(alg, data).digest()
    return f"{alg}-{base64.b64encode(digest).decode('ascii')}"


class _ExternalSriAuditor(HTMLParser):
    def __init__(self, dynamic_exempt_hosts: set[str]) -> None:
        super().__init__(convert_charrefs=True)
        self._exempt = dynamic_exempt_hosts
        self.findings: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        url = ""
        if tag_l == "script":
            url = attr_map.get("src", "")
        elif tag_l == "link":
            rel = {r.lower() for r in attr_map.get("rel", "").split()}
            as_attr = attr_map.get("as", "").lower()
            if rel & {"stylesheet", "modulepreload"} or ("preload" in rel and as_attr in ("style", "script")):
                url = attr_map.get("href", "")
        if not url:
            return
        parsed = urlsplit(url)
        # "" with a hostname is a protocol-relative URL (`//cdn.example.net/lib.js`): external too
        if parsed.scheme not in ("", "http", "https") or not parsed.hostname:
            return
        host = parsed.hostname.lower().rstrip(".")
        if host in self._exempt or any(host.endswith("." + e) for e in self._exempt):
            return
        integrity = attr_map.get("integrity", "")
        crossorigin = attr_map.get("crossorigin", "").lower()
        if not integrity:
            self.findings.append(f"<{tag_l}> missing SRI integrity attribute: {url}")
        else:
            tokens = [t for t in integrity.split() if t]
            if not tokens or not any(_SRI_HASH_RX.fullmatch(t) for t in tokens):
                self.findings.append(f"<{tag_l}> weak or malformed SRI integrity hash: {url}")
        if crossorigin not in ("anonymous", "use-credentials"):
            self.findings.append(f"<{tag_l}> missing crossorigin='anonymous' for SRI: {url}")


def audit_html_external_sri(
    html: str,
    dynamic_exempt_hosts: Iterable[str] = (),
) -> list[str]:
    """Audit rendered HTML for external CDN <script>/<link> tags missing SHA-384/512 SRI or crossorigin."""
    exempt = {h.strip().lower().lstrip(".") for h in dynamic_exempt_hosts if (h or "").strip()}
    auditor = _ExternalSriAuditor(exempt)
    auditor.feed(html)
    auditor.close()
    return auditor.findings


# ---------------------------------------------------------------------------
# 2. CWE-502 Zero-Pickle HMAC-SHA256 Signed JSON Store
# ---------------------------------------------------------------------------
def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _retry_while_shared(operation: Callable[[], object], attempts: int = 100, delay_sec: float = 0.01):
    """Run a file operation, retrying the PermissionError Windows raises while another process
    has the file open. POSIX has no such state, so there the first error is final."""
    for attempt in range(attempts):
        try:
            return operation()
        except PermissionError:
            if os.name != "nt" or attempt == attempts - 1:
                raise
            time.sleep(delay_sec)


@contextlib.contextmanager
def _interprocess_lock(lock_path: str, timeout_sec: float = 10.0) -> Iterator[None]:
    """Hold an exclusive lock shared by every process using `lock_path` (flock / msvcrt)."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Could not lock {lock_path} within {timeout_sec:g}s.") from exc
                time.sleep(0.005)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


class SignedJsonStore:
    """Tamper-evident JSON persistence replacing Python `pickle` for shared cache / IPC files.

    Properties:
    - Zero arbitrary code execution surface (no `pickle`)
    - Explicit ISO-8601 tagging for `datetime` and `date` values; data that merely looks like a
      tag (`{"__dt__": ...}`) is escaped, so it neither turns into a date nor breaks the file
    - Domain-separated HMAC-SHA256 integrity envelope verified with `hmac.compare_digest`
    - Atomic file replacement via PID/thread-scoped `.tmp` + `os.replace()`
    """

    def __init__(self, secret: str, domain_prefix: bytes = b"sjs1:") -> None:
        if not secret or len(secret) < 16:
            raise ValueError("SignedJsonStore requires a secret of at least 16 characters.")
        self._key = secret.encode("utf-8")
        self._prefix = domain_prefix

    _TYPE_TAGS = frozenset(("__dt__", "__d__", "__esc__"))

    @classmethod
    def encode_types(cls, obj):
        if isinstance(obj, datetime.datetime):
            return {"__dt__": obj.isoformat()}
        if isinstance(obj, datetime.date):
            return {"__d__": obj.isoformat()}
        if isinstance(obj, dict):
            encoded = {str(k): cls.encode_types(v) for k, v in obj.items()}
            looks_like_tag = len(encoded) == 1 and not cls._TYPE_TAGS.isdisjoint(encoded)
            return {"__esc__": encoded} if looks_like_tag else encoded
        if isinstance(obj, (list, tuple)):
            return [cls.encode_types(x) for x in obj]
        return obj

    @classmethod
    def decode_types(cls, obj):
        if isinstance(obj, dict):
            if len(obj) == 1:
                if "__dt__" in obj and isinstance(obj["__dt__"], str):
                    return datetime.datetime.fromisoformat(obj["__dt__"])
                if "__d__" in obj and isinstance(obj["__d__"], str):
                    return datetime.date.fromisoformat(obj["__d__"])
                if isinstance(obj.get("__esc__"), dict):
                    return {k: cls.decode_types(v) for k, v in obj["__esc__"].items()}
            return {k: cls.decode_types(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls.decode_types(x) for x in obj]
        return obj

    def dumps(self, payload: dict) -> bytes:
        body_b = json.dumps(self.encode_types(payload), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, self._prefix + body_b, hashlib.sha256).hexdigest()
        envelope = {"v": 1, "sig": sig, "body": body_b.decode("utf-8")}
        return json.dumps(envelope, ensure_ascii=False).encode("utf-8")

    def loads(self, raw: bytes) -> Optional[dict]:
        try:
            env = json.loads(raw.decode("utf-8"))
            if not isinstance(env, dict) or env.get("v") != 1:
                return None
            sig = env.get("sig")
            body = env.get("body")
            if not isinstance(sig, str) or len(sig) != 64 or not isinstance(body, str):
                return None
            expected = hmac.new(self._key, self._prefix + body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            parsed = self.decode_types(json.loads(body))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def write_file(self, path: str, payload: dict) -> None:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            data = self.dumps(payload)
            with open(tmp_path, "wb") as fh:
                fh.write(data)
            _retry_while_shared(lambda: os.replace(tmp_path, path))
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise

    def read_file(self, path: str) -> Optional[dict]:
        if not os.path.isfile(path):
            return None
        try:
            return self.loads(_retry_while_shared(lambda: _read_bytes(path)))
        except OSError:
            return None


# ---------------------------------------------------------------------------
# 3. Safe XML Parsing Guard (XXE & Billion Laughs Defense)
# ---------------------------------------------------------------------------
_XML_PROLOG_MAX_BYTES = 64 * 1024
_XML_PROLOG_STEP = 256


def _reject_xml_doctype(data: bytes, encoding: Optional[str]) -> None:
    """Raise ValueError if the document has a DOCTYPE, the only place entities can be declared.

    Asks Expat, the parser ElementTree itself uses, instead of searching the bytes: a byte search
    missed the same declaration in UTF-16 and refused `<!DOCTYPE` quoted in CDATA or a comment.
    A DOCTYPE must come before the root element, so only that prolog is read, in small steps:
    Expat finishes the step in which it finds the DOCTYPE, and a step is too short for a bomb.
    """
    seen: list[str] = []
    parser = expat.ParserCreate(encoding)
    parser.StartDoctypeDeclHandler = lambda *_args: seen.append("doctype")
    parser.StartElementHandler = lambda *_args: seen.append("root")
    prolog = data[:_XML_PROLOG_MAX_BYTES]
    error: Optional[expat.ExpatError] = None
    try:
        for start in range(0, len(prolog), _XML_PROLOG_STEP):
            parser.Parse(prolog[start : start + _XML_PROLOG_STEP], False)
            if seen:
                break
        else:
            parser.Parse(b"", True)  # Expat >= 2.6 may hold back a token until told the input ended
    except expat.ExpatError as exc:
        error = exc
    if seen[:1] == ["root"]:
        return
    if seen:
        raise ValueError("Forbidden XML declaration (DOCTYPE/ENTITY) rejected.")
    if len(data) > len(prolog):
        raise ValueError(f"No XML root element within the first {_XML_PROLOG_MAX_BYTES} bytes.")
    malformed = ET.ParseError(str(error))
    malformed.code, malformed.position = error.code, (error.lineno, error.offset)
    raise malformed from error


def safe_xml_fromstring(raw_xml: bytes | str, max_bytes: int = 5 * 1024 * 1024) -> ET.Element:
    """Parse external XML/RSS/Atom feeds after rejecting DOCTYPE/ENTITY declarations and size bombs."""
    # A str is already decoded, so an encoding="..." in its XML declaration no longer applies
    encoding = "utf-8" if isinstance(raw_xml, str) else None
    data = raw_xml.encode("utf-8") if isinstance(raw_xml, str) else raw_xml
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("Empty XML payload.")
    if len(data) > max_bytes:
        raise ValueError(f"XML payload exceeds limit ({max_bytes} bytes).")
    data = bytes(data)
    _reject_xml_doctype(data, encoding)
    return ET.fromstring(data, parser=ET.XMLParser(encoding=encoding))


# ---------------------------------------------------------------------------
# 4. Outbound HTTPS SSRF 5-Layer Validator (Ready for Socket DNS Pinning)
# ---------------------------------------------------------------------------
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".lan", ".home")
_SSRF_BLOCKED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),  # deprecated 6to4 relay anycast (RFC 7526)
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_SSRF_BLOCKED_V6_NETS = (
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/23"),  # IETF protocol assignments: Teredo, benchmarking, ORCHID
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("3fff::/20"),  # documentation (RFC 9637)
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),  # deprecated site-local
)
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
# Letters, digits and hyphens only: urlsplit() also accepts `evil.example\.hooks.example.com`
_HOSTNAME_RX = re.compile(r"(?=.{1,253}\Z)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+")


def is_strictly_global_ip(ip_str: str) -> bool:
    """Return True ONLY if ip_str is a publicly routable global IPv4/IPv6 address.

    Explicitly blocks zone-scoped literals (`%eth0`), unwraps IPv4-mapped IPv6
    (`::ffff:0:0/96`), and rejects NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
    6to4 (`2002::/16`), Teredo (`2001::/32`), IPv6 ULA/cloud IMDS (`fd00:ec2::254`,
    `fc00::/7`), link-local (`fe80::/10`, `169.254.0.0/16`), CGNAT (`100.64.0.0/10`),
    benchmarking/documentation, multicast, reserved ranges and any IPv6 address outside
    global unicast (`2000::/3`) independent of interpreter CVE-2024-4032 patch level.
    """
    raw = (ip_str or "").strip()
    if not raw or "%" in raw:
        return False
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        else:
            if addr.sixtofour is not None or addr.teredo is not None or addr not in _IPV6_GLOBAL_UNICAST:
                return False
            if any(addr in net for net in _SSRF_BLOCKED_V6_NETS):
                return False
    if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _SSRF_BLOCKED_V4_NETS):
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _normalized_allowlist(entries: Optional[Iterable[str]], name: str) -> list[str]:
    out = []
    for raw in entries or ():
        entry = (raw or "").strip().lower().strip(".")
        if not entry:
            # e.g. os.environ.get("X", "").split(",") == [""]: a config error, not "allow any host"
            raise ValueError(f"{name} has an empty entry; refusing to treat it as an open allowlist.")
        out.append(entry)
    return out


def validate_outbound_https_url(
    raw_url: str,
    allowed_exact_hosts: Optional[Iterable[str]] = None,
    allowed_host_suffixes: Optional[Iterable[str]] = None,
    resolver: Optional[Callable[[str], Sequence[str]]] = None,
) -> tuple[str, str, str]:
    """Validate an outbound webhook or Web Push URL and return `(normalized_url, host, pinned_ip)`.

    Request the returned URL, not `raw_url`: it is rebuilt around `host`, so the connection asks
    for exactly the name you pin. Pass the returned `(host, pinned_ip)` into a thread-local
    socket DNS pin with `allow_redirects=False` to defeat TOCTOU DNS Rebinding and 302 SSRF
    pivots. Hostnames must be ASCII; give internationalised names in their `xn--` form.
    """
    url = (raw_url or "").strip()
    if len(url) < 12 or len(url) > 1000 or re.search(r"[\x00-\x20\x7f]", url):
        raise ValueError("Invalid URL length or control characters.")
    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port.") from exc
    if parsed.scheme != "https" or parsed.username or parsed.password or port not in (None, 443):
        raise ValueError("Only HTTPS on default port 443 without credentials is allowed.")
    host = (parsed.hostname or "").lower().removesuffix(".")
    if not _HOSTNAME_RX.fullmatch(host) or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError("Blocked internal or invalid hostname.")

    exact_set = set(_normalized_allowlist(allowed_exact_hosts, "allowed_exact_hosts"))
    # A suffix only matches at a label boundary: "example.com" allows
    # "hooks.example.com" but never "evilexample.com" (anyone can register that).
    suffix_list = ["." + sfx for sfx in _normalized_allowlist(allowed_host_suffixes, "allowed_host_suffixes")]
    # Passing an allowlist at all -- even an empty one -- means "only these hosts". Deciding by
    # the normalised contents instead let entries such as "." switch the allowlist off.
    if allowed_exact_hosts is not None or allowed_host_suffixes is not None:
        host_ok = (host in exact_set) or any(
            host.endswith(sfx) and len(host) > len(sfx) for sfx in suffix_list
        )
        if not host_ok:
            raise ValueError(f"Host '{host}' is not in the outbound allowlist.")

    if resolver is None:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        ips = [info[4][0] for info in infos]
    else:
        ips = list(resolver(host))

    if not ips:
        raise ValueError("DNS resolution returned no addresses.")

    global_ips: list[str] = []
    for ip in ips:
        if not is_strictly_global_ip(ip):
            raise ValueError(f"Resolved non-public IP address rejected (SSRF guard): {ip}")
        if ip not in global_ips:
            global_ips.append(ip)

    # Prefer IPv4 pinned address when available for predictable TLS/SNI transport
    pinned = next((ip for ip in global_ips if ":" not in ip), global_ips[0])
    return urlunsplit(("https", host, parsed.path or "/", parsed.query, "")), host, pinned


# ---------------------------------------------------------------------------
# 5. Pure ASGI Security Gateway Primitives & 2026 Security Headers
# ---------------------------------------------------------------------------
_PATH_TRAVERSAL_RX = re.compile(r"(?i)(?:\.\.[/\\]|%2e%2e|%252e|\\|\x00)")
_PATH_SEGMENT_SPLIT_RX = re.compile(r"[/\\]")
# Once decoded, ';' starts a Servlet path parameter (`..;/` is normalised to `..`), and '?'
# or '#' start a query or fragment when a proxy decodes before forwarding (`..%3F` -> `..`).
_SEGMENT_NAME_END_RX = re.compile(r"[;?#]")


def path_has_traversal(path: str, max_decode_rounds: int = 3, decode_delimiters: bool = True) -> bool:
    """Return True if `path` holds a dot-dot segment once percent-encoding is undone.

    Pass the raw request path, still percent-encoded (ASGI `scope["raw_path"]`). A single
    regex over it misses mixed spellings such as `..%2f`, `.%2e/`, `%2e./` and a trailing
    `/..`. Flagged: a `..` segment, also with a `;` path parameter (`..;/`) or an encoded
    `?`/`#` right after it; NUL, also behind `%25` layers; and percent-encoding that is
    still changing after `max_decode_rounds` (layered-encoding evasion).

    Trade-off: browsers resolve the literal and `%2e` dot-segment spellings before sending
    (WHATWG URL Standard), but a page can legitimately put `..%2F` inside a path segment,
    e.g. `'/search/' + encodeURIComponent('../utils')`. By default that is rejected too,
    because a proxy or backend that decodes `%2F`, `%5C`, `%3B`, `%3F` or `%23` before
    resolving the path would traverse. (Spring Security's StrictHttpFirewall is stricter
    still: by default it rejects every URL holding an encoded slash, a semicolon, a
    backslash or an encoded percent.) To accept such values in the path -- better: move
    them to the query string -- pass `decode_delimiters=False`: only literal `/`, `\\` and
    `;` then delimit segments and each segment is decoded on its own, so encoded
    delimiters stay data while `%2e%2e`, `%252e%252e` and `..;/` are still caught. Do that
    only when nothing in front of the app decodes delimiters before routing.
    """
    if decode_delimiters:
        units = [path]
    else:
        units = [segment.split(";", 1)[0] for segment in _PATH_SEGMENT_SPLIT_RX.split(path)]
    for unit in units:
        candidate = unit
        for _ in range(max_decode_rounds + 1):
            if "\x00" in candidate:
                return True
            if decode_delimiters:
                for segment in _PATH_SEGMENT_SPLIT_RX.split(candidate):
                    if _SEGMENT_NAME_END_RX.split(segment, 1)[0] == "..":
                        return True
            elif candidate == "..":
                return True
            decoded = unquote(candidate)
            if decoded == candidate:
                break
            candidate = decoded
        else:
            return True  # still changing after max_decode_rounds: layered-encoding evasion
    return False


# A match is answered 403 and counts towards a ban, so the rules are kept narrow: product names
# end at a segment boundary (not `/blog/graphql-vs-rest`), and names that are also everyday words
# count only where the product itself listens (`/metrics`, not `/docs/metrics`).
# Remove what you serve yourself, or its visitors get banned: `/graphql`, `/mcp`, `/v1/models`,
# anything under `/metrics/`, or any path that ends in `.php` or `.map`.
_EXPLOIT_PATH_RX = re.compile(
    # Files and directories that are never a page, anywhere in the path
    r"(?i)(?:^|/)(?:\.env|\.git(?!book(?:/|$))|\.svn|\.hg|\.aws|\.ssh|\.kube|\.npmrc|\.ht(?:access|passwd)|\.mcp\.json|"
    r"phpinfo\.php|wp-config\.php|xmlrpc\.php|backup\.zip|dump\.sql|db\.sql)"
    # Other products' consoles, anywhere in the path
    r"|(?:^|/)(?:id_rsa|wp-admin|wp-login|wp-json|phpmyadmin[\d._-]*|adminer[\d._-]*|jolokia|debug/pprof|manager/html|"
    r"openapi\.json)(?=[/;.]|$)"
    # Everyday words, only at the root
    r"|^/(?:(?:api/)?(?:mcp|graphql|swagger(?:-ui|-resources)?|actuator)|metrics|solr|v1/chat/completions|v1/models)(?=[/;.]|$)"
    r"|\.(?:src\.js|map|php|asp|aspx|jsp|cgi|bak|sql|swp|old)$"
)

_UA_CHROME_VER_RX = re.compile(r"(?i)(?:chrome|crios|edg)/(\d{2,3})\.")
_CH_CHROME_VER_RX = re.compile(r'(?i)"(?:google chrome|chromium|microsoft edge)"\s*;\s*v="(\d{2,3})"')
_CH_HEADLESS_RX = re.compile(r"(?i)headlesschrome|phantomjs|electron")


def detect_browser_client_hints_incoherence(
    user_agent: str,
    headers: Mapping[str, str],
) -> Optional[str]:
    """Detect provably self-contradictory Sec-CH-UA* vs User-Agent headers from headless/proxy bots.

    Only evaluates when Sec-CH-UA* headers are actually present, guaranteeing zero false
    positives on Firefox, Safari, mobile WebViews, and standard API clients.
    """
    low = {k.lower(): (v or "").strip() for k, v in headers.items()}
    ch_ua = low.get("sec-ch-ua", "")
    ch_full = low.get("sec-ch-ua-full-version-list", "")
    ch_plat = low.get("sec-ch-ua-platform", "").strip('"').lower()
    ch_mob = low.get("sec-ch-ua-mobile", "")
    if not (ch_ua or ch_full or ch_plat or ch_mob):
        return None
    if _CH_HEADLESS_RX.search(ch_ua) or _CH_HEADLESS_RX.search(ch_full):
        return "headless_client_hints_brand"
    ua_l = (user_agent or "").lower()
    if ch_plat:
        if "windows nt" in ua_l and ch_plat not in ("windows", "unknown", ""):
            return "client_hints_platform_mismatch"
        if "macintosh" in ua_l and "iphone" not in ua_l and "ipad" not in ua_l and ch_plat not in ("macos", "unknown", ""):
            return "client_hints_platform_mismatch"
        if "android" in ua_l and ch_plat in ("windows", "macos", "chrome os"):
            return "client_hints_platform_mismatch"
    if ch_mob == "?1" and ("windows nt" in ua_l or ("macintosh" in ua_l and "mobile" not in ua_l)):
        return "client_hints_mobile_mismatch"
    if ch_ua:
        m_ua = _UA_CHROME_VER_RX.search(user_agent or "")
        m_ch = _CH_CHROME_VER_RX.findall(ch_ua)
        if m_ua and m_ch:
            ua_v = int(m_ua.group(1))
            ch_vs = [int(x) for x in m_ch]
            if all(abs(ua_v - cv) > 10 for cv in ch_vs):
                return "client_hints_version_mismatch"
    return None


def _path_under(path: str, prefixes: Iterable[str]) -> bool:
    """True if `path` is one of `prefixes` or below it: `/api/v1` covers `/api/v1/x`, not `/api/v10`."""
    bases = [prefix.rstrip("/") for prefix in prefixes]
    return any(path == base or path.startswith(base + "/") for base in bases)


@dataclass(frozen=True)
class GatewayDecision:
    allowed: bool
    status_code: int = 200
    reason: str = "ok"


class SecurityGatewayEvaluator:
    """Stateless + sliding-window L7 gateway checks suitable for Pure ASGI middleware."""

    FORBIDDEN_OVERRIDE_HEADERS = ("x-original-url", "x-rewrite-url", "x-override-url", "x-forwarded-prefix")
    FORBIDDEN_METHOD_OVERRIDE_HEADERS = ("x-http-method-override", "x-method-override", "x-http-method")
    ALLOWED_HTTP_METHODS = frozenset(("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"))
    _MULTI_SLASH_RX = re.compile(r"/{2,}")
    # `//`, `/./` and `/;x/`: some servers drop these, so `/./actuator/env` is `/actuator/env` there
    _EMPTY_SEGMENTS_RX = re.compile(r"/(?:\.?(?:;[^/]*)?/)+")
    # The value ends at the next ';' or ',': stopping at a space let `app.example.com @evil.example` pass
    _FORWARDED_HOST_RX = re.compile(r'(?i)(?:^|[;,\s])host\s*=\s*(?:"([^"]*)"(?=\s*(?:[;,]|$))|([^;,]*))')
    _HOST_PORT_RX = re.compile(r"(\[[0-9a-f:.]+\]|[^\[\]:]+)(?::[0-9]{1,5})?")

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        allowed_origins: Iterable[str],
        cors_open_prefixes: Iterable[str] = ("/api/v1",),
        scan_ip_limit: int = 5,
        scan_subnet_limit: int = 15,
        scan_window_sec: int = 600,
        ban_duration_sec: int = 1800,
        now_fn: Callable[[], float] = time.time,
        ipv4_subnet_prefix: int = 24,
        ipv6_subnet_prefix: int = 48,
        max_tracked_keys: int = 50_000,
        path_decode_delimiters: bool = True,
        max_tracked_bans: Optional[int] = None,
        reject_override_headers: bool = True,
        reject_method_override_headers: bool = True,
        validate_forwarded_host: bool = True,
        allowed_methods: Optional[Iterable[str]] = None,
        max_header_count: int = 100,
        max_header_bytes: int = 16_384,
        max_query_params: int = 40,
        check_client_hints_coherence: bool = True,
    ) -> None:
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower().rstrip("/") for o in allowed_origins}
        self.cors_open_prefixes = tuple(cors_open_prefixes)
        if any(not prefix.startswith("/") for prefix in self.cors_open_prefixes):
            # "" (an unset environment variable) would exempt every path from the CSRF guard
            raise ValueError("cors_open_prefixes must be paths starting with '/'.")
        self.scan_ip_limit = scan_ip_limit
        self.scan_subnet_limit = scan_subnet_limit
        self.scan_window_sec = scan_window_sec
        self.ban_duration_sec = ban_duration_sec
        if not (0 < int(ipv4_subnet_prefix) <= 32 and 0 < int(ipv6_subnet_prefix) <= 128):
            # Fail at start-up, not with a ValueError on every evaluate()
            raise ValueError("ipv4_subnet_prefix must be 1-32 and ipv6_subnet_prefix 1-128.")
        self.ipv4_subnet_prefix = int(ipv4_subnet_prefix)
        self.ipv6_subnet_prefix = int(ipv6_subnet_prefix)
        self.max_tracked_keys = max(16, int(max_tracked_keys))
        self.max_tracked_bans = max(16, int(max_tracked_keys if max_tracked_bans is None else max_tracked_bans))
        # Bans refused because the ban table was full of live bans. Export it and alert on growth:
        # it means more banned networks than the table holds (block them at the edge as well).
        self.ban_overflows = 0
        self.path_decode_delimiters = path_decode_delimiters  # see path_has_traversal()
        self.reject_override_headers = reject_override_headers
        self.reject_method_override_headers = reject_method_override_headers
        self.validate_forwarded_host = validate_forwarded_host
        self.allowed_methods = (
            frozenset(m.upper() for m in allowed_methods)
            if allowed_methods is not None
            else self.ALLOWED_HTTP_METHODS
        )
        self.max_header_count = max(8, int(max_header_count))
        self.max_header_bytes = max(512, int(max_header_bytes))
        self.max_query_params = max(4, int(max_query_params))
        self.check_client_hints_coherence = check_client_hints_coherence
        self._now = now_fn
        self._lock = threading.Lock()
        self._ip_hits: dict[str, list[float]] = {}
        self._sub_hits: dict[str, list[float]] = {}
        self._bans: dict[str, float] = {}

    # One shared key for every client value that is not an IP address. Using such a value as-is
    # let a spoofed client "203.0.113.0/24" collide with that subnet's key and ban all of it.
    INVALID_CLIENT_KEY = "invalid-client-ip"
    _NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")

    @classmethod
    def _parse_client_ip(cls, ip: str):
        text = (ip or "").strip()
        if text.startswith("["):  # "[2001:db8::1]" or "[2001:db8::1]:51234"
            text = text[1:].split("]", 1)[0]
        elif text.count(":") == 1:  # "203.0.113.7:51234": some proxies forward the port too
            text = text.split(":", 1)[0]
        try:
            addr = ipaddress.ip_address(text.split("%", 1)[0])  # drop a zone id (fe80::1%eth0)
        except ValueError:
            return None
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped is not None:
                # Dual-stack listeners ([::]) report IPv4 clients as ::ffff:a.b.c.d
                return addr.ipv4_mapped
            if addr in cls._NAT64_WELL_KNOWN:
                # Behind a stateless IPv4->IPv6 translator (RFC 6052 well-known prefix) every IPv4
                # client sits in 64:ff9b::/48 -- the same self-DoS as the ::ffff case.
                return ipaddress.IPv4Address(int(addr) & 0xFFFF_FFFF)
        return addr

    @classmethod
    def client_key(cls, ip: str) -> str:
        """Canonical per-client key: `::ffff:203.0.113.7`, `203.0.113.7:51234`,
        `64:ff9b::203.0.113.7` and `203.0.113.7` share one bucket."""
        addr = cls._parse_client_ip(ip)
        return str(addr) if addr is not None else cls.INVALID_CLIENT_KEY

    @classmethod
    def subnet_key(cls, ip: str, ipv4_prefix: int = 24, ipv6_prefix: int = 48) -> str:
        """Aggregate a client address into its network (IPv4 /24, IPv6 /48 by default).

        Parses the address instead of splitting text. Splitting on ':' put every
        IPv4-mapped client of a dual-stack listener into one key ('::ffff'), so a few
        scanners banned all IPv4 users; it also gave two addresses of the same IPv6 /48
        different keys whenever their '::' compression differed.
        """
        addr = cls._parse_client_ip(ip)
        if addr is None:
            return cls.INVALID_CLIENT_KEY
        prefix = ipv4_prefix if addr.version == 4 else ipv6_prefix
        return str(ipaddress.ip_network((addr, prefix), strict=False))

    def _hit_within_limit(self, bucket: dict[str, list[float]], key: str, now: float, limit: int) -> bool:
        arr = [t for t in bucket.pop(key, ()) if now - t < self.scan_window_sec]
        within = len(arr) < limit
        if within:
            arr.append(now)
        bucket[key] = arr  # re-insert last: dict order doubles as least-recently-seen order
        return within

    def _enforce_state_bounds(self, now: float) -> None:
        """Cap per-key tracking state (CWE-770): one IPv6 /64 alone holds 2**64 source addresses.

        Hit counters may be dropped (a client's count restarts); live bans never are, see _ban().
        """
        self._prune_expired_bans(now)
        for table in (self._ip_hits, self._sub_hits):
            if len(table) <= self.max_tracked_keys:
                continue
            stale = [k for k, hits in table.items() if not hits or now - hits[-1] >= self.scan_window_sec]
            for k in stale:
                del table[k]
            # Still too big: drop the least recently seen keys down to 90% (amortised O(1) per hit).
            excess = len(table) - (self.max_tracked_keys * 9) // 10
            if excess > 0:
                for k in list(itertools.islice(iter(table), excess)):
                    del table[k]

    def _prune_expired_bans(self, now: float) -> None:
        # Bans sit in expiry order (all last ban_duration_sec and are re-inserted when set), so
        # expired ones are at the front: amortised O(1).
        for k in list(itertools.takewhile(lambda key: self._bans[key] <= now, self._bans)):
            del self._bans[k]

    def _ban(self, key: str, now: float) -> None:
        """Record a ban without ever evicting a live one (caller holds the lock).

        Evicting the oldest ban to make room let anyone who can get more networks banned than
        the table holds (cheap with IPv6 /48s) lift an earlier ban. A full table now refuses the
        new ban and counts it in `ban_overflows`; that offender still gets 403 on scanner paths.
        """
        self._bans.pop(key, None)
        if len(self._bans) >= self.max_tracked_bans:
            self._prune_expired_bans(now)
            if len(self._bans) >= self.max_tracked_bans:
                self.ban_overflows += 1
                return
        self._bans[key] = now + self.ban_duration_sec

    def _is_allowed_host(self, value: str) -> bool:
        """Accept only `host` or `host:port` with an allowlisted host.

        Cutting the value at its first ':' let `app.example.com:@evil.example` through, which a
        URL built from the header sends to `evil.example`.
        """
        match = self._HOST_PORT_RX.fullmatch(value.strip().lower())
        return match is not None and match.group(1) in self.allowed_hosts

    def evaluate(
        self,
        method: str,
        path: str,
        query_string: str,
        headers: Mapping[str, str] | Sequence[tuple[bytes | str, bytes | str]],
        client_ip: str,
    ) -> GatewayDecision:
        """Check one request.

        `path` should be the raw, still percent-encoded path (ASGI
        `scope["raw_path"].decode("latin-1")`). `headers` may be a mapping OR raw ASGI
        `(name, value)` pairs; passing raw pairs additionally enables duplicate-Host,
        conflicting Content-Length / Transfer-Encoding (CL.TE / TE.CL), CRLF/NUL, and
        header-bomb detection.

        `client_ip` decides who gets banned: use the socket peer, or a header only when a proxy
        you run overwrites it. If every request shows the proxy's own address, five scanner
        hits ban all users behind it.
        """
        method_u = (method or "GET").upper()
        now = self._now()

        # 0) Unsafe HTTP Method Guard (TRACE/TRACK/CONNECT/non-standard -> 405)
        if method_u not in self.allowed_methods:
            return GatewayDecision(False, 405, "method_not_allowed")

        # Normalize headers (preserving duplicates when raw ASGI header pairs are passed)
        raw_pairs: list[tuple[str, str]] = []
        if isinstance(headers, Mapping):
            for k, v in headers.items():
                raw_pairs.append((str(k), str(v)))
        else:
            for k, v in headers:
                ks = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
                vs = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
                raw_pairs.append((ks, vs))

        # 0b) Header-Bomb (431) & Raw Smuggling / CRLF / Duplicate-Host / CL.TE Guard (400)
        if len(raw_pairs) > self.max_header_count:
            return GatewayDecision(False, 431, "header_count_limit_exceeded")

        hdrs: dict[str, str] = {}
        host_vals: list[str] = []
        xfh_vals: list[str] = []
        fwd_vals: list[str] = []
        cl_vals: list[str] = []
        has_te = False
        for k_raw, v_raw in raw_pairs:
            if len(k_raw) + len(v_raw) > self.max_header_bytes:
                return GatewayDecision(False, 431, "header_size_limit_exceeded")
            if any(c in k_raw for c in ("\r", "\n", "\x00")) or any(c in v_raw for c in ("\r", "\n", "\x00")):
                return GatewayDecision(False, 400, "header_crlf_or_nul_injection")
            kl = k_raw.lower()
            if kl == "host":
                host_vals.append(v_raw.strip().lower())
            elif kl == "x-forwarded-host":
                xfh_vals.append(v_raw.strip().lower())
            elif kl == "forwarded":
                fwd_vals.append(v_raw.strip())
            elif kl == "content-length":
                cl_s = v_raw.strip()
                if not (cl_s.isascii() and cl_s.isdigit()):  # str.isdigit() alone accepts "\u00b2"
                    return GatewayDecision(False, 400, "malformed_content_length")
                cl_vals.append(cl_s)
            elif kl == "transfer-encoding" and v_raw.strip():
                has_te = True
            if self.reject_override_headers and kl in self.FORBIDDEN_OVERRIDE_HEADERS and v_raw.strip():
                return GatewayDecision(False, 400, "forbidden_routing_override_header")
            if self.reject_method_override_headers and kl in self.FORBIDDEN_METHOD_OVERRIDE_HEADERS and v_raw.strip():
                return GatewayDecision(False, 400, "forbidden_method_override_header")
            hdrs[kl] = v_raw

        if len(host_vals) > 1:
            return GatewayDecision(False, 400, "duplicate_host_header")
        if (has_te and cl_vals) or (len(cl_vals) > 1 and len(set(cl_vals)) > 1):
            return GatewayDecision(False, 400, "http_request_smuggling_cl_te")

        # 1) Trusted Host & Multi-Value X-Forwarded-Host Header Validation (421 Misdirected Request)
        if not host_vals or not host_vals[0]:
            return GatewayDecision(False, 400, "missing_host_header")
        if not self._is_allowed_host(host_vals[0]):
            return GatewayDecision(False, 421, "untrusted_host")
        if self.validate_forwarded_host:
            claimed = [part for raw_xfh in xfh_vals if raw_xfh for part in raw_xfh.split(",")]
            for raw_fwd in fwd_vals:
                for fm in self._FORWARDED_HOST_RX.finditer(raw_fwd):
                    claimed.append(fm.group(1) if fm.group(1) is not None else fm.group(2))
            if not all(self._is_allowed_host(item) for item in claimed):
                return GatewayDecision(False, 421, "untrusted_forwarded_host")

        # `GET http://host/admin` (absolute-form) routes to /admin while the checks below see "http:/..."
        if path and not path.startswith("/") and not (path == "*" and method_u == "OPTIONS"):
            return GatewayDecision(False, 400, "unsupported_request_target")
        norm_path = self._MULTI_SLASH_RX.sub("/", path or "/")

        # 2) URI / Query length, Query-Param HPP Bomb, Null-byte & Path Traversal Guard (400 Bad Request)
        if (
            len(path) > 1024
            or len(query_string) > 4096
            or query_string.count("&") >= self.max_query_params
            or "\x00" in path
            or "\x00" in query_string
            or _PATH_TRAVERSAL_RX.search(path)
            or path_has_traversal(path, decode_delimiters=self.path_decode_delimiters)
        ):
            return GatewayDecision(False, 400, "path_traversal_or_uri_limit")

        # 3) Cross-Site CSRF / Origin Guard (403 Forbidden)
        sfs = (hdrs.get("sec-fetch-site") or "").strip().lower()
        if method_u in ("POST", "PUT", "PATCH", "DELETE") and not _path_under(norm_path, self.cors_open_prefixes):
            origin = (hdrs.get("origin") or "").strip().lower().rstrip("/")
            if (origin and origin not in self.allowed_origins) or (norm_path.startswith("/api/") and sfs == "cross-site"):
                return GatewayDecision(False, 403, "cross_site_csrf_blocked")

        # 4) Active Auto-Ban Check (client IP or its subnet). Each ban expires on its own:
        #    an expired IP ban must not lift a still-active ban on its subnet.
        ip_key = self.client_key(client_ip)
        sub = self.subnet_key(client_ip, self.ipv4_subnet_prefix, self.ipv6_subnet_prefix)
        with self._lock:
            for key in (ip_key, sub):
                until = self._bans.get(key)
                if until is None:
                    continue
                if now < until:
                    return GatewayDecision(False, 403, "scanner_auto_banned")
                del self._bans[key]

        # 5) Exploit Scanner Path Detection + Auto-30min Ban (also `/%2eenv` given a raw path)
        decoded_path = self._EMPTY_SEGMENTS_RX.sub("/", unquote(norm_path))
        if _EXPLOIT_PATH_RX.search(norm_path) or _EXPLOIT_PATH_RX.search(decoded_path):
            # Any web page can make its visitors' browsers request `/.env` here. Refuse that too, but
            # do not count it: otherwise the page gets those visitors banned from your service. A
            # scanner may copy the header to escape the ban; it still gets nothing but 403.
            # Nor count a request without a client address (the app listens on a Unix socket, say):
            # all of these share one key, so a ban would lock out everybody.
            if sfs != "cross-site" and client_ip:
                with self._lock:
                    if not self._hit_within_limit(self._ip_hits, ip_key, now, self.scan_ip_limit):
                        self._ban(ip_key, now)
                    elif not self._hit_within_limit(self._sub_hits, sub, now, self.scan_subnet_limit):
                        self._ban(sub, now)
                    self._enforce_state_bounds(now)
            return GatewayDecision(False, 403, "exploit_scanner_path")

        # 6) Browser Client-Hints (Sec-CH-UA*) Coherence Guard (Headless & Proxy-Spoofed AI Scrapers)
        if self.check_client_hints_coherence:
            anom = detect_browser_client_hints_incoherence(hdrs.get("user-agent", ""), hdrs)
            if anom:
                return GatewayDecision(False, 403, anom)

        return GatewayDecision(True, 200, "ok")

    @staticmethod
    def build_security_headers(
        path: str,
        csp: str = (
            "default-src 'self'; worker-src 'self'; manifest-src 'self'; media-src 'self'; "
            "script-src-attr 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'self'; upgrade-insecure-requests"
        ),
        reporting_endpoint: Optional[str] = None,
    ) -> dict[str, str]:
        """Return 2026 baseline HTTP security headers with route-tiered CORP, CSP3, and optional Reporting-Endpoints."""
        norm_p = SecurityGatewayEvaluator._MULTI_SLASH_RX.sub("/", path or "/")
        # Frameworks route the decoded path and some ignore case, so `/%61dmin` and `/Admin` reach
        # the admin pages: the stricter tiers go by the path as it may be routed.
        routed_p = SecurityGatewayEvaluator._MULTI_SLASH_RX.sub("/", unquote(norm_p)).lower()
        is_admin_path = routed_p.startswith(("/admin", "/api/admin"))
        if is_admin_path or routed_p.startswith("/api/auth"):
            corp = "same-origin"
        elif _path_under(norm_p, ("/og", "/static", "/api/v1")):
            corp = "cross-origin"
        else:
            corp = "same-site"

        effective_csp = csp
        rep_hdr: Optional[str] = None
        if reporting_endpoint:
            ep = reporting_endpoint.strip()
            parsed = urlsplit(ep)
            if parsed.scheme != "https" or not parsed.netloc or any(c in ep for c in ('"', "\r", "\n", "\x00")):
                raise ValueError("reporting_endpoint must be a valid HTTPS URL without quotes or control chars.")
            rep_hdr = f'csp-endpoint="{ep}"'
            if "report-to " not in effective_csp:
                effective_csp = f"{effective_csp}; report-to csp-endpoint"

        if is_admin_path:
            # Browsers ignore X-Frame-Options when the CSP has frame-ancestors, whatever it says
            kept = [d.strip() for d in effective_csp.split(";") if d.strip()]
            kept = [d for d in kept if d.split(None, 1)[0].lower() != "frame-ancestors"]
            effective_csp = "; ".join([*kept, "frame-ancestors 'none'"])

        out = {
            # `preload` is for you to add, on purpose: https://hstspreload.org/#opt-in
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": effective_csp,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY" if is_admin_path else "SAMEORIGIN",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()",
            "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
            "Cross-Origin-Resource-Policy": corp,
            "X-Permitted-Cross-Domain-Policies": "none",
        }
        if rep_hdr:
            out["Reporting-Endpoints"] = rep_hdr
        if is_admin_path:
            out["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            out["Pragma"] = "no-cache"
            out["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        elif routed_p.startswith("/api/"):
            out["Cache-Control"] = "no-store"
        return out


# ---------------------------------------------------------------------------
# 6. Multi-Worker Zero-Pickle JWT jti Revocation, __Host- Cookies & Safe Redirects
# ---------------------------------------------------------------------------
class RevocationStoreError(RuntimeError):
    """The revocation file exists but cannot be read or fails its integrity check."""


class SignedJtiRevocationStore:
    """Multi-worker, zero-pickle HMAC-SHA256 signed JSON denylist for stateless JWT revocation (ASVS V7.4/V9.2).

    - `revoke()` re-reads and rewrites the file under an inter-process lock (`<store_path>.lock`),
      so logouts handled by different workers at the same time do not overwrite each other.
    - A file that exists but cannot be read or verified raises RevocationStoreError; reading it as
      "nothing is revoked" would bring every logged-out token back. Refuse the request (503).
      After rotating the secret on purpose, delete the old file.
    - Set `max_entries` above the number of tokens revoked within one token lifetime: a full list
      drops the entries closest to expiry, and those tokens work again until they expire.
    - One host only. Several hosts need a shared store such as Redis `SET <jti> 1 EX <ttl>`.
    """

    def __init__(
        self,
        secret: str,
        store_path: str,
        max_entries: int = 20_000,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self._store = SignedJsonStore(secret, domain_prefix=b"jti1:")
        self._path = store_path
        self._max = max(16, int(max_entries))
        self._now = now_fn
        self._lock = threading.Lock()
        self._entries: dict[str, float] = {}
        self._seen: Optional[tuple[int, int, int]] = None

    def _file_version(self) -> Optional[tuple[int, int, int]]:
        """Identify the current file. The timestamp alone misses a second write in the same clock tick."""
        try:
            st = os.stat(self._path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RevocationStoreError(f"Cannot check the revocation file {self._path}.") from exc
        return st.st_mtime_ns, st.st_size, st.st_ino

    def _sync_from_disk_locked(self, now: float, force: bool = False) -> None:
        version = self._file_version()
        if version is None or (version == self._seen and not force):
            return
        try:
            raw = _retry_while_shared(lambda: _read_bytes(self._path))
        except FileNotFoundError:
            return
        except OSError as exc:
            raise RevocationStoreError(f"Cannot read the revocation file {self._path}.") from exc
        data = self._store.loads(raw)
        if data is None:
            raise RevocationStoreError(f"The revocation file {self._path} fails its integrity check.")
        for k, v in data.items():
            if isinstance(k, str) and isinstance(v, (int, float)) and float(v) > now:
                self._entries[k] = float(v)
        for k in [k for k, exp in list(self._entries.items()) if exp <= now]:
            self._entries.pop(k, None)
        self._seen = version

    def revoke(self, jti: str, exp_ts: float) -> bool:
        key = (jti or "").strip()
        if not key or len(key) > 128:
            return False
        now = self._now()
        until = max(now + 60.0, float(exp_ts))
        os.makedirs(os.path.dirname(os.path.abspath(self._path)), exist_ok=True)
        # In this order is_revoked(), which every request calls, does not wait for other workers
        with _interprocess_lock(f"{self._path}.lock"), self._lock:
            self._sync_from_disk_locked(now, force=True)
            self._entries[key] = until
            for k in [k for k, exp in list(self._entries.items()) if exp <= now]:
                self._entries.pop(k, None)
            if len(self._entries) > self._max:
                drop_n = len(self._entries) - self._max
                for k, _ in sorted(self._entries.items(), key=lambda kv: kv[1])[:drop_n]:
                    self._entries.pop(k, None)
            self._store.write_file(self._path, dict(self._entries))
            self._seen = self._file_version()
        return True

    def is_revoked(self, jti: Optional[str]) -> bool:
        key = (jti or "").strip()
        if not key:
            return False
        now = self._now()
        with self._lock:
            self._sync_from_disk_locked(now)
            exp = self._entries.get(key)
            if exp is None:
                return False
            if exp <= now:
                self._entries.pop(key, None)
                return False
            return True


_COOKIE_TOKEN_RX = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def build_host_cookie_header(
    base_name: str,
    value: str,
    max_age: int = 86400,
    is_https: bool = True,
    samesite: str = "Lax",
) -> str:
    """Build an RFC 6265bis __Host- cookie header (Secure, HttpOnly, Path=/, no Domain) to defeat cookie tossing."""
    if not _COOKIE_TOKEN_RX.fullmatch(base_name or ""):
        raise ValueError("Invalid cookie base name.")
    if any(c in (value or "") for c in ("\r", "\n", ";", "\x00")):
        raise ValueError("Cookie value contains forbidden characters.")
    ss = samesite if samesite in ("Strict", "Lax", "None") else "Lax"
    name = f"__Host-{base_name}" if is_https else base_name
    parts = [f"{name}={value}", f"Max-Age={max(0, int(max_age))}", "Path=/", "HttpOnly", f"SameSite={ss}"]
    if is_https:
        parts.append("Secure")
    return "; ".join(parts)


def read_host_cookie(cookies: Mapping[str, str], base_name: str, allow_unprefixed: bool = False) -> str:
    """Read `__Host-<name>`, the cookie a sibling subdomain can neither set nor shadow.

    `allow_unprefixed=True` also accepts plain `<name>` when the prefixed cookie is absent. Any
    subdomain can plant that one in a browser that has no session yet, so use it only for local
    HTTP development (`build_host_cookie_header(is_https=False)`) or a short migration.
    """
    value = cookies.get(f"__Host-{base_name}") or ""
    if not value and allow_unprefixed:
        value = cookies.get(base_name) or ""
    return value


def safe_internal_redirect(raw_target: str, fallback: str = "/") -> str:
    """Validate relative internal redirect paths against CWE-601 Open Redirect and header injection."""
    target = (raw_target or "").strip()
    if not target or len(target) > 512:
        return fallback
    if re.search(r"[\x00-\x1f\x7f\\]", target):  # browsers drop a tab: "/\t/evil.example" is "//evil.example"
        return fallback
    if not target.startswith("/") or target.startswith("//"):
        return fallback
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return fallback
    return target


# ---------------------------------------------------------------------------
# 7. OWASP API4 DoS Primitives (Streaming JSON Depth & SQL LIKE Wildcard Escaping)
# ---------------------------------------------------------------------------
class JsonDepthTracker:
    """O(n) streaming JSON nesting depth guard safe across chunked HTTP bodies (CWE-674).

    Accurately ignores '{', '}', '[', ']' inside JSON string literals and handles
    escaped quotes split across chunks so legitimate payloads with braces in text pass.

    Counts UTF-8 bytes (RFC 8259 section 8.1). Decode the body as UTF-8 before `json.loads()`:
    given bytes, that also detects UTF-16/32, where this count can be misled.
    """

    __slots__ = ("depth", "in_str", "esc", "max_depth")

    def __init__(self, max_depth: int = 32) -> None:
        self.depth = 0
        self.in_str = False
        self.esc = False
        self.max_depth = max(1, int(max_depth))

    def feed(self, chunk: bytes | str) -> bool:
        """Feed a body chunk and return True if nesting depth exceeds `max_depth`."""
        if isinstance(chunk, str):  # iterating a str gives characters, which never equal a byte value
            chunk = chunk.encode("utf-8", "replace")
        d = self.depth
        ins = self.in_str
        esc = self.esc
        md = self.max_depth
        for b in chunk:
            if ins:
                if esc:
                    esc = False
                elif b == 92:  # '\\'
                    esc = True
                elif b == 34:  # '"'
                    ins = False
            else:
                if b == 34:  # '"'
                    ins = True
                elif b == 123 or b == 91:  # '{' or '['
                    d += 1
                    if d > md:
                        self.depth = d
                        return True
                elif b == 125 or b == 93:  # '}' or ']'
                    if d > 0:
                        d -= 1
        self.depth = d
        self.in_str = ins
        self.esc = esc
        return False


def escape_sql_like(raw: str, max_len: int = 60) -> str:
    """Escape SQL LIKE wildcards (\\, %, _) to prevent wildcard scan amplification (OWASP API4).

    Pair with ORM `escape='\\\\'` (e.g., SQLAlchemy `.ilike(f'%{escape_sql_like(q)}%', escape='\\\\')`).
    """
    cleaned = (raw or "").strip()[: max(1, int(max_len))]
    return cleaned.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------------------
# 8. CIS Docker Benchmark Container Runtime Posture Auditor
# ---------------------------------------------------------------------------
def audit_container_cis_inspect(
    inspect_obj: Mapping[str, object],
    require_non_root: bool = False,
    max_pids: int = 512,
) -> list[str]:
    """Audit a `docker inspect <container>` JSON object against CIS Docker Benchmark v1.8.0 controls.

    Returns an empty list when all runtime hardening checks pass. Covers the controls below, not
    the whole benchmark.
    """
    findings: list[str] = []
    hc = inspect_obj.get("HostConfig") if isinstance(inspect_obj.get("HostConfig"), Mapping) else {}
    cfg = inspect_obj.get("Config") if isinstance(inspect_obj.get("Config"), Mapping) else {}

    if hc.get("Privileged") is True:
        findings.append("CIS 5.5: container runs in privileged mode")
    if hc.get("ReadonlyRootfs") is not True:
        findings.append("CIS 5.13: root filesystem is not mounted read-only")
    cap_drop = [str(c).upper() for c in (hc.get("CapDrop") or ())]
    if "ALL" not in cap_drop:
        findings.append("CIS 5.4: CapDrop does not include ALL")
    cap_add = [str(c).upper() for c in (hc.get("CapAdd") or ())]
    if cap_add:
        findings.append(f"CIS 5.4: unnecessary Linux capabilities added ({', '.join(cap_add)})")
    sec_opt = [str(s).lower() for s in (hc.get("SecurityOpt") or ())]
    if not any("no-new-privileges" in s and "false" not in s for s in sec_opt):
        findings.append("CIS 5.26: no-new-privileges:true security_opt missing")
    pids = hc.get("PidsLimit")
    if not isinstance(pids, int) or pids <= 0 or pids > max_pids:
        findings.append(f"CIS 5.29: PidsLimit must be between 1 and {max_pids} (got {pids!r})")
    mem = hc.get("Memory")
    if not isinstance(mem, int) or mem <= 0:
        findings.append("CIS 5.11: container memory limit is not configured")
    if str(hc.get("NetworkMode") or "").lower() == "host":
        findings.append("CIS 5.10: container shares host network namespace")
    if str(hc.get("PidMode") or "").lower() == "host":
        findings.append("CIS 5.16: container shares host process namespace")
    if str(hc.get("IpcMode") or "").lower() == "host":
        findings.append("CIS 5.17: container shares host IPC namespace")
    if any(s.replace("=", ":") == "seccomp:unconfined" for s in sec_opt):
        findings.append("CIS 5.22: default seccomp profile is disabled")
    sources = [str(m.get("Source") or "") for m in (inspect_obj.get("Mounts") or ()) if isinstance(m, Mapping)]
    sources += [str(b).split(":", 1)[0] for b in (hc.get("Binds") or ())]
    if any(src.endswith("docker.sock") or src in ("/", "/run", "/run/", "/var/run", "/var/run/") for src in sources):
        findings.append("CIS 5.32: Docker socket is mounted, which gives control of the host")
    if require_non_root:
        user = str(cfg.get("User") or "").strip().lower()
        if not user or user in ("0", "root", "0:0", "root:root"):
            findings.append("CIS 4.1: container runs as root user")
    return findings


# ---------------------------------------------------------------------------
# 9. Inline-Script / JSON-LD Breakout Defense, W3C CSP Reporting & RFC 9116
# ---------------------------------------------------------------------------
_CSP_REPORT_ALLOWED_MEDIA_TYPES = frozenset((
    "application/reports+json",
    "application/csp-report",
    "application/json",
))
_CTRL_CHARS_RX = re.compile(r"[\x00-\x1f\x7f]")


def serialize_script_json(obj: object) -> str:
    """Safely serialize JSON for inline <script> or <script type='application/ld+json'> blocks (CWE-79).

    Escapes <, >, &, ', U+2028, and U+2029 using RFC 8259 valid Unicode escapes so HTML parsers
    never break out on </script> or <!-- and older JS engines never choke on line separators.
    """
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("'", "\\u0027")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def scrub_csp_report_uri(raw: object, max_len: int = 200) -> str:
    """Strip query strings, fragments, and control characters from CSP report URIs to prevent token/PII leaks."""
    s = _CTRL_CHARS_RX.sub("", str(raw or "").strip())
    if not s:
        return ""
    if s in ("inline", "eval", "data", "blob", "self", "wasm-eval"):
        return s
    return s.split("#", 1)[0].split("?", 1)[0][: max(16, int(max_len))]


@dataclass(frozen=True)
class CspReportParseResult:
    ok: bool
    status_code: int
    reason: str
    reports: tuple[dict[str, str], ...] = ()


def parse_and_scrub_csp_reports(
    raw_bytes: bytes,
    content_type: str,
    max_bytes: int = 16_384,
    max_batch: int = 10,
    max_json_depth: int = 32,
) -> CspReportParseResult:
    """Validate and sanitize W3C Reporting API v1 (application/reports+json) & legacy CSP v2 payloads.

    Enforces media-type allowlist (415), body size cap (413), O(n) streaming JSON depth cap (400),
    batch size cap, and query/fragment PII scrubbing before telemetry storage.
    """
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct not in _CSP_REPORT_ALLOWED_MEDIA_TYPES:
        return CspReportParseResult(False, 415, "unsupported_media_type")
    if len(raw_bytes) > max_bytes:
        return CspReportParseResult(False, 413, "payload_too_large")
    if not raw_bytes.strip():
        return CspReportParseResult(True, 204, "empty")
    tracker = JsonDepthTracker(max_json_depth)
    if tracker.feed(raw_bytes):
        return CspReportParseResult(False, 400, "json_depth_exceeded")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    except Exception:
        return CspReportParseResult(False, 400, "malformed_json")

    out: list[dict[str, str]] = []
    if isinstance(parsed, list):
        for entry in parsed[: max(1, int(max_batch))]:
            if not isinstance(entry, dict):
                continue
            r_type = str(entry.get("type") or "").strip().lower()
            if r_type and r_type != "csp-violation":
                continue
            body = entry.get("body")
            if isinstance(body, dict) and body:
                out.append({
                    "directive": str(body.get("effectiveDirective") or body.get("violatedDirective") or "unknown")[:64],
                    "blocked": scrub_csp_report_uri(body.get("blockedURL") or body.get("blocked-uri") or ""),
                    "document": scrub_csp_report_uri(body.get("documentURL") or entry.get("url") or ""),
                    "disposition": str(body.get("disposition") or "enforce")[:16],
                })
    elif isinstance(parsed, dict):
        body = parsed.get("csp-report") if isinstance(parsed.get("csp-report"), dict) else parsed
        if isinstance(body, dict) and any(
            body.get(k) for k in ("violated-directive", "effective-directive", "blocked-uri", "effectiveDirective")
        ):
            out.append({
                "directive": str(body.get("effective-directive") or body.get("violated-directive") or body.get("effectiveDirective") or "unknown")[:64],
                "blocked": scrub_csp_report_uri(body.get("blocked-uri") or body.get("blockedURL") or ""),
                "document": scrub_csp_report_uri(body.get("document-uri") or body.get("documentURL") or ""),
                "disposition": str(body.get("disposition") or "enforce")[:16],
            })
    else:
        return CspReportParseResult(False, 400, "invalid_report_root")
    return CspReportParseResult(True, 204, "ok", tuple(out))


def audit_security_txt_rfc9116(
    body: str,
    now_utc: Optional[datetime.datetime] = None,
    max_days_ahead: int = 366,
) -> list[str]:
    """Audit a /.well-known/security.txt body against RFC 9116 mandatory fields and freshness (<1 yr)."""
    findings: list[str] = []
    now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)

    contacts: list[str] = []
    expires_vals: list[str] = []
    canonicals: list[str] = []
    policies: list[str] = []
    for raw_line in (body or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        field, val = line.split(":", 1)
        f_l = field.strip().lower()
        v = val.strip()
        if f_l == "contact":
            contacts.append(v)
        elif f_l == "expires":
            expires_vals.append(v)
        elif f_l == "canonical":
            canonicals.append(v)
        elif f_l == "policy":
            policies.append(v)

    if not contacts:
        findings.append("RFC 9116 §2.5.3: missing required Contact field")
    else:
        for c in contacts:
            if not (c.startswith("mailto:") or c.startswith("https://") or c.startswith("tel:")):
                findings.append(f"RFC 9116 §2.5.3: Contact must use mailto:, https://, or tel: ({c})")

    if len(expires_vals) != 1:
        findings.append(f"RFC 9116 §2.5.5: expected exactly one Expires field (found {len(expires_vals)})")
    else:
        try:
            exp_dt = datetime.datetime.fromisoformat(expires_vals[0].replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                findings.append("RFC 9116 §2.5.5: Expires timestamp must include timezone offset or Z")
            else:
                delta_days = (exp_dt - now).total_seconds() / 86400.0
                if delta_days <= 0:
                    findings.append("RFC 9116 §2.5.5: security.txt Expires timestamp is in the past")
                elif delta_days > max_days_ahead:
                    findings.append(f"RFC 9116 §2.5.5: Expires exceeds recommended {max_days_ahead}-day freshness window ({int(delta_days)}d)")
        except ValueError:
            findings.append(f"RFC 9116 §2.5.5: malformed ISO-8601 Expires timestamp ({expires_vals[0]})")

    for can in canonicals:
        if not can.startswith("https://") or not can.endswith("/.well-known/security.txt"):
            findings.append(f"RFC 9116 §2.5.2: Canonical should be an HTTPS /.well-known/security.txt URI ({can})")
    for pol in policies:
        if not pol.startswith("https://"):
            findings.append(f"RFC 9116 §2.5.7: Policy URI should use HTTPS ({pol})")
    return findings


# ---------------------------------------------------------------------------
# 10. Standard Webhooks v1 HMAC-SHA256 Signing & Replay-Protected Verification
# ---------------------------------------------------------------------------
# No '.': it separates id, timestamp and body in the signed text, so a dotted id could be re-split
_WEBHOOK_ID_RX = re.compile(r"[A-Za-z0-9_-]{8,128}")


def _decode_webhook_secret(secret: str) -> bytes:
    """Decode Standard Webhooks `whsec_<base64>` secrets or fall back to raw UTF-8 secret bytes."""
    s = (secret or "").strip()
    if not s:
        raise ValueError("Webhook secret must not be empty.")
    if s.startswith("whsec_"):
        raw = base64.b64decode(s[6:], validate=True)
        if len(raw) < 16:
            raise ValueError("Decoded whsec_ secret must be at least 16 bytes.")
        return raw
    raw = s.encode("utf-8")
    if len(raw) < 16:
        raise ValueError("Webhook secret must be at least 16 bytes.")
    return raw


def sign_standard_webhook(
    raw_body: bytes,
    secret: str,
    webhook_id: Optional[str] = None,
    timestamp: Optional[int] = None,
) -> dict[str, str]:
    """Generate Standard Webhooks v1 headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`).

    Signs `f"{webhook_id}.{webhook_timestamp}.".encode() + raw_body` with HMAC-SHA256
    and encodes the digest as `v1,<base64>`.
    """
    if not isinstance(raw_body, (bytes, bytearray)):
        raise TypeError("raw_body must be raw UTF-8 bytes before JSON parsing.")
    key = _decode_webhook_secret(secret)
    wh_id = webhook_id or f"msg_{secrets.token_hex(12)}"
    if not _WEBHOOK_ID_RX.fullmatch(wh_id):
        raise ValueError("Invalid webhook_id format.")
    wh_ts = str(int(time.time() if timestamp is None else timestamp))
    signed_content = f"{wh_id}.{wh_ts}.".encode("utf-8") + bytes(raw_body)
    sig_b64 = base64.b64encode(hmac.new(key, signed_content, hashlib.sha256).digest()).decode("ascii")
    return {
        "webhook-id": wh_id,
        "webhook-timestamp": wh_ts,
        "webhook-signature": f"v1,{sig_b64}",
    }


@dataclass(frozen=True)
class WebhookVerifyResult:
    ok: bool
    reason: str
    webhook_id: str = ""
    timestamp: int = 0


class StandardWebhookVerifier:
    """Constant-time, replay-protected Standard Webhooks v1 verifier with key-rotation support (CWE-294/208).

    Enforces:
    1. Strict `webhook-id` & integer `webhook-timestamp` syntax
    2. Timestamp tolerance window (`+/- max_skew_sec`, default 300s)
    3. Multi-secret & multi-signature (`v1,<b64> v1,<b64>`) rotation with `hmac.compare_digest`
    4. Thread-safe bounded nonce cache rejecting duplicate `webhook-id` replays inside the window

    Answering a delivery: a sender repeats it, with the same `webhook-id` and a new timestamp,
    until it gets a 2xx. So answer 2xx only once the event is stored, and call
    `release(webhook_id)` if that fails, or the retry is refused and the event is lost.
    `nonce_replayed` alone does not mean you have it: the first delivery may still be in progress.
    Look the id up in the events you have stored, and answer 2xx if it is there, 503 if not. You
    need that record anyway: this cache lives in one process and only covers the replay window.
    """

    def __init__(
        self,
        signing_secrets: Sequence[str] | str,
        max_skew_sec: int = 300,
        max_nonces: int = 10_000,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        raw_list = [signing_secrets] if isinstance(signing_secrets, str) else list(signing_secrets)
        if not raw_list:
            raise ValueError("At least one webhook signing secret is required.")
        self._keys: tuple[bytes, ...] = tuple(_decode_webhook_secret(s) for s in raw_list)
        self._max_skew = max(1, int(max_skew_sec))
        self._max_nonces = max(16, int(max_nonces))
        self._now = now_fn
        self._lock = threading.Lock()
        self._seen_nonces: dict[str, float] = {}

    def verify(self, raw_body: bytes, headers: Mapping[str, str]) -> WebhookVerifyResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return WebhookVerifyResult(False, "invalid_body_type")
        h_low = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
        wh_id = h_low.get("webhook-id", "")
        wh_ts_s = h_low.get("webhook-timestamp", "")
        wh_sig_hdr = h_low.get("webhook-signature", "")

        if not wh_id or not _WEBHOOK_ID_RX.fullmatch(wh_id):
            return WebhookVerifyResult(False, "invalid_webhook_id")
        if not re.fullmatch(r"[0-9]{9,12}", wh_ts_s):
            return WebhookVerifyResult(False, "invalid_timestamp")
        if not wh_sig_hdr:
            return WebhookVerifyResult(False, "missing_signature")

        wh_ts = int(wh_ts_s)
        now_f = float(self._now())
        if abs(now_f - wh_ts) > self._max_skew:
            return WebhookVerifyResult(False, "timestamp_out_of_window", wh_id, wh_ts)

        signed_content = f"{wh_id}.{wh_ts_s}.".encode("utf-8") + bytes(raw_body)
        expected_sigs = [
            base64.b64encode(hmac.new(k, signed_content, hashlib.sha256).digest())
            for k in self._keys
        ]

        matched = False
        for token in wh_sig_hdr.split():
            if not token.startswith("v1,"):
                continue
            # Bytes: compare_digest() raises TypeError for a str with non-ASCII characters
            cand = token[3:].encode("utf-8", "replace")
            if not cand:
                continue
            for exp in expected_sigs:
                if hmac.compare_digest(cand, exp):
                    matched = True
                    break
            if matched:
                break

        if not matched:
            return WebhookVerifyResult(False, "signature_mismatch", wh_id, wh_ts)

        ttl = max(60, self._max_skew * 2 + 1)  # outlive a timestamp max_skew ahead of our clock
        with self._lock:
            prev_exp = self._seen_nonces.get(wh_id)
            if prev_exp is not None and prev_exp > now_f:
                return WebhookVerifyResult(False, "nonce_replayed", wh_id, wh_ts)
            if len(self._seen_nonces) >= self._max_nonces:
                for k in [k for k, exp in list(self._seen_nonces.items()) if exp <= now_f]:
                    self._seen_nonces.pop(k, None)
            if len(self._seen_nonces) >= self._max_nonces:
                drop_n = max(1, len(self._seen_nonces) // 5)
                for k, _ in sorted(self._seen_nonces.items(), key=lambda kv: kv[1])[:drop_n]:
                    self._seen_nonces.pop(k, None)
            self._seen_nonces[wh_id] = now_f + ttl

        return WebhookVerifyResult(True, "ok", wh_id, wh_ts)

    def release(self, webhook_id: str) -> None:
        """Forget a verified id whose processing failed, so the sender's retry is accepted."""
        with self._lock:
            self._seen_nonces.pop(webhook_id, None)


# ---------------------------------------------------------------------------
# 11. Real-Time PII & OPSEC Zero-Leak Auditor + GRC/AI JSONL Exporter
# ---------------------------------------------------------------------------
# Not \b: for Python a Korean letter and "_" belong to the word, so 010-1234-5678로 and hong_900101-1234567 had no edge.
_START, _END = r"(?<![0-9A-Za-z])", r"(?![0-9A-Za-z])"
_PII_AUDIT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("kr_mobile_phone", re.compile(
        r"(?:\+82[-. ]?(?:\(0\)|0)?|" + _START + r"0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}" + _END
    )),
    # Starts with a birth date, which rules out most millisecond timestamps. No checksum test:
    # numbers issued since October 2020 no longer carry one.
    ("kr_resident_or_foreigner_id", re.compile(
        _START + r"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[- ]?[1-8]\d{6}" + _END
    )),
    # Visa, Mastercard (51-55 and 2221-2720), Discover; then American Express. Luhn-checked below.
    # The lookahead tries every start: in `order 4512 4111 1111 1111 1111` the card comes second.
    ("payment_card_pan", re.compile(
        r"(?=(" + _START + r"(?:(?:4\d{3}|5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720|6011|65\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}"
        r"|3[47]\d{2}[- ]?\d{6}[- ]?\d{5})" + _END + r"))"
    )),
    # RFC 5321 lengths. Without a limit, text like "a-a-a-..." takes time quadratic in its length.
    ("email_address", re.compile(
        _START + r"[A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}" + _END
    )),
    # No \b: keys also turn up as `backup_AKIA...` or `token%3Dghp_...`
    ("private_key_or_cloud_secret", re.compile(
        r"BEGIN (?:[A-Z]+ )?PRIVATE KEY|(?:AKIA|ASIA)[0-9A-Z]{16}|gh[opsur]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    )),
)


def _luhn_valid(number: str) -> bool:
    """Check digit every payment card number carries; a random digit string passes 1 time in 10."""
    total = 0
    for position, digit in enumerate(int(c) for c in reversed(number) if c.isdigit()):
        doubled = digit * 2 if position % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def audit_text_pii_and_opsec(
    text: str,
    forbidden_identifiers: Sequence[str] = (),
    allow_emails: Iterable[str] = (),
) -> list[str]:
    """Audit public HTML, UGC, logs, or B2B dataset exports for PII, secrets, and operator OPSEC leaks.

    Returns a list of finding codes (empty list = PASS). Never includes raw matched secret values
    in findings so audit output itself stays safe to log.
    """
    src = str(text or "")
    if not src:
        return []
    allowed_em = {e.strip().lower() for e in allow_emails if e and e.strip()}
    findings: list[str] = []
    for label, rx in _PII_AUDIT_PATTERNS:
        if label == "email_address":
            matches = [m.group(0).lower() for m in rx.finditer(src)]
            bad = [m for m in matches if m not in allowed_em]
            if bad:
                findings.append(f"{label}:count={len(bad)}")
        else:
            matches = [m.group(m.lastindex or 0) for m in rx.finditer(src)]
            if label == "payment_card_pan":
                matches = [m for m in matches if _luhn_valid(m)]
            if matches:
                findings.append(f"{label}:count={len(matches)}")
    src_l = src.lower()
    for ident in forbidden_identifiers:
        tok = (ident or "").strip()
        if tok and tok.lower() in src_l:
            findings.append("opsec_forbidden_identifier_matched")
            break
    return findings


# `schema_version` of docs/SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json (a unit test keeps them equal)
TAXONOMY_SCHEMA_VERSION = "1.12.0"


def export_controls_jsonl(
    controls: Sequence[Mapping[str, object]],
    schema_version: str = TAXONOMY_SCHEMA_VERSION,
) -> str:
    """Serialize a list of security control dictionaries into NDJSON/JSONL for GRC, SIEM, or RAG ingestion."""
    lines = []
    for ctrl in controls:
        rec = {"schema_version": schema_version, **dict(ctrl)}
        lines.append(json.dumps(rec, ensure_ascii=False, separators=(",", ":")))
    return "\n".join(lines) + ("\n" if lines else "")
