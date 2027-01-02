"""Looks at YOUR OWN service from outside, without logging in, after every release (Python 3.11+ stdlib).

What it checks: pages that must stay closed to strangers (admin pages, diagnostic functions), texts that
must not appear, ports that must not answer from the internet (databases), and whether an answer shows
resident registration numbers or a private key.

WHY: an admin page stayed open for 45 hours after a change to the login; a diagnostic function answered
without a login; databases were open to the internet; admin pages were found with a search engine.
Everybody outside could see it, and nobody inside looked.

    python outside_check.py outside-check.json    (start with templates/sme-ops/outside-check.example.json)

Run it on a computer outside your company network, for example on a phone hotspot: inside, doors are open
that are closed for everybody else. It sends one plain GET per page, without cookies or login, one after the
other, and only to the hosts you list; your access log shows it as "outside-check". When you change the
gateway, the proxy or the headers, run redteam_audit.py as well: that one sends unusual requests to see
whether the protections work, this one makes ordinary visits to see whether something is open.
On a Mac, Python from python.org trusts no certificate until its "Install Certificates.command" was run once.

Put a page that must be open (expect_status 200) at the end of the list. Otherwise a firewall that blocks
this computer makes every page look closed. A gateway that bans scanners (security_gateway.py does) counts
visits to /.env and backup.sql: a third run within ten minutes shuts out this internet address for half an
hour, and in the office that is everybody.

Exit code: 0 = everything as expected, 1 = something is open or could not be checked, 2 = wrong settings.

Honest limit: it only sees the pages and ports you list, and only what a visitor without a login sees. When a
page moves, change the list: its old address answers 404 and looks closed. In a single-page app every address
answers 200, so list the addresses of the API. A 403 from a bot filter looks like a closed page, and so does
a port that the network of this computer blocks. An address that must not answer at all belongs in
closed_ports. A text in must_not_contain is found only as it is written there: list 010-0000-1234 and 01000001234.
IPv6 is only checked if this computer has it. It does not know what search engines have already
stored: search for site:your-domain. A 13-digit number may also be a product barcode.
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import html
import http.client
import json
import pathlib
import re
import socket
import ssl
import string
import sys
import time
from typing import Collection
from urllib.parse import SplitResult, quote, urljoin, urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "backend-python-fastapi"))
from redteam_audit import DEFAULT_UA  # noqa: E402
from security_gateway import audit_text_pii_and_opsec  # noqa: E402

MAX_PAGES, MAX_PORTS = 200, 50  # enough for your own service, useless as a scanner
PAGE_SECONDS, PORT_SECONDS = 10.0, 3.0
MAX_BODY = 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1", "localhost")

OK, OPEN, UNKNOWN = "통과", "위험", "확인 못함"
PERSONAL = {
    "kr_resident_or_foreigner_id": "주민등록번호로 보이는 숫자",
    "private_key_or_cloud_secret": "개인키나 접속키로 보이는 글자",
}


def allowed_url(url: str, allowed_hosts: Collection[str]) -> SplitResult:
    """Take the address apart. Raises ValueError if this tool must not open it."""
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname or "", parts.port
    except ValueError:  # its text may repeat a part of the address
        raise ValueError("주소의 형식이 잘못됐습니다.") from None
    if "@" in parts.netloc:
        raise ValueError("주소에 아이디나 비밀번호를 넣을 수 없습니다.")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOOPBACK):
        raise ValueError("https:// 로 시작하는 주소만 확인합니다.")
    if host not in allowed_hosts:
        raise ValueError(f"allowed_hosts 에 없는 주소입니다: {host}. https:// 나 * 없이 이름만 똑같이 적으세요.")
    return parts


def _need(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_number(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high  # not isinstance(): True is an int as well


def _entries(config: dict, key: str, limit: int, required: set[str], optional: set[str]) -> list[dict]:
    entries = config.get(key, [])
    _need(isinstance(entries, list) and len(entries) <= limit, f"{key} 는 {limit}개 이하의 목록이어야 합니다.")
    for number, entry in enumerate(entries, 1):
        _need(isinstance(entry, dict) and required <= entry.keys() <= required | optional and _is_text(entry["name"]),
              f"{key} {number}번째: {', '.join(sorted(required))} 가 모두 있어야 하고, 모르는 항목이 있으면 안 됩니다.")
    return entries


def _once(pairs: list[tuple[str, object]]) -> dict:
    """json.loads() silently drops the first of two "pages" lists, and its pages would never be checked."""
    _need(len(dict(pairs)) == len(pairs), "같은 항목이 두 번 있습니다. 하나로 합치세요.")
    return dict(pairs)


def read_config(text: str) -> dict:
    """Parse the settings and refuse everything that is not understood, before the first request is sent."""
    try:
        config = json.loads(text, object_pairs_hook=_once)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 형식이 잘못됐습니다({exc.lineno}번째 줄 근처).") from None
    except RecursionError:  # thousands of brackets
        raise ValueError("JSON 형식이 잘못됐습니다.") from None
    known = {"allowed_hosts", "pages", "closed_ports"}
    _need(isinstance(config, dict) and config.keys() <= known, f"설정에는 {', '.join(sorted(known))} 만 쓸 수 있습니다.")
    hosts = config.get("allowed_hosts")
    _need(isinstance(hosts, list) and all(map(_is_text, hosts)), "allowed_hosts 에 우리 회사의 주소를 적으세요.")
    allowed = {host.lower() for host in hosts}
    pages = _entries(config, "pages", MAX_PAGES, {"name", "url", "expect_status"}, {"expect_redirect_to", "must_not_contain"})
    ports = _entries(config, "closed_ports", MAX_PORTS, {"name", "host", "port"}, set())
    _need(pages or ports, "확인할 pages 나 closed_ports 가 없습니다.")
    for number, page in enumerate(pages, 1):
        try:
            _need(_is_text(page["url"]), "url 이 비어 있습니다.")
            allowed_url(page["url"], allowed)
            status = page["expect_status"]
            _need(isinstance(status, list) and status and all(_is_number(s, 200, 599) for s in status),
                  "expect_status 는 [401, 403, 404] 같은 목록이어야 합니다.")
            login = page.get("expect_redirect_to", "/")
            _need(_is_text(login), "expect_redirect_to 가 비어 있습니다.")
            urljoin(page["url"], login)  # ValueError if it is broken
            texts = page.get("must_not_contain", [])
            _need(isinstance(texts, list) and all(map(_is_text, texts)), "must_not_contain 은 글자의 목록이어야 합니다.")
        except ValueError as exc:
            raise ValueError(f"pages {number}번째: {exc}") from None
    for number, entry in enumerate(ports, 1):
        _need(_is_text(entry["host"]) and entry["host"].lower() in allowed and _is_number(entry["port"], 1, 65535),
              f"closed_ports {number}번째: host 는 allowed_hosts 에 있어야 하고 port 는 1~65535 의 숫자여야 합니다.")
    return {"allowed_hosts": allowed, "pages": pages, "closed_ports": ports}


def _printable(address: str) -> str:
    """Percent-encode spaces, control characters and Korean letters, as a browser does."""
    return quote(address, safe=string.punctuation)


def fetch(address: SplitResult, timeout: float = PAGE_SECONDS) -> tuple[int, str, bytes, bool]:
    """One GET. Returns (status, Location header, body, whether the body is complete)."""
    if address.scheme == "https":
        port = 443 if address.port is None else address.port
        connection = http.client.HTTPSConnection(address.hostname, port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(address.hostname, 80 if address.port is None else address.port, timeout=timeout)
    target = _printable((address.path or "/") + (f"?{address.query}" if address.query else ""))
    headers = {"User-Agent": f"{DEFAULT_UA} outside-check", "Connection": "close"}
    deadline = time.monotonic() + timeout
    with contextlib.closing(connection):
        connection.request("GET", target, headers=headers)
        with connection.getresponse() as response:
            size, body = response.length, b""
            try:
                while (size is None or len(body) < size) and len(body) <= MAX_BODY and time.monotonic() < deadline:
                    chunk = response.read1(65536)
                    if not chunk:
                        size = len(body) if size is None else size
                        break
                    body += chunk
            except (OSError, http.client.HTTPException):
                pass  # the status is known, and it counts also when the body does not end
            plain = response.getheader("Content-Encoding", "identity").lower() == "identity"
            return response.status, response.getheader("Location", ""), body, plain and len(body) == size


def _shows(body: bytes, text: str) -> bool:
    """Korean text may arrive as UTF-8 or EUC-KR, and written as \\ud68c, \\uD68C or &#xD68C; (.NET does both)."""
    for encoding in ("utf-8", "cp949"):
        page = body.decode(encoding, "replace")
        plain = re.sub(r'\\(?:u([0-9A-Fa-f]{4})|(["/\\]))', lambda m: chr(int(m[1], 16)) if m[1] else m[2], page)
        if text in page or text in html.unescape(re.sub(r"&#\d{9,}", "", plain)):  # unescape() gives up on a number of thousands of digits
            return True
    return False


def _starts_with(target: str, prefix: str) -> bool:
    """A prefix of the path, never of the host: app.example.com is not app.example.com.evil.example.
    The first page (/) stands only for itself: it would be a prefix of /admin/dashboard as well."""
    there, login = urlsplit(target), urlsplit(prefix)
    if login.path in ("", "/") and there.path not in ("", "/"):
        return False
    return there[:2] == login[:2] and target.startswith(prefix)


def judge_page(page: dict, status: int, location: str, body: bytes, complete: bool = True) -> tuple[str, str]:
    """Compare an answer with what the settings expect. Returns (통과 | 위험 | 확인 못함, explanation)."""
    found, unclear = [], []
    texts, login = page.get("must_not_contain", []), page.get("expect_redirect_to")
    if 300 <= status < 400:  # also if expect_status has a 302: a redirect may lead to the login or to the open page
        target = urljoin(page["url"], location)
        if not login or not _starts_with(target, urljoin(page["url"], login)):
            there = urlsplit(target)  # shown without what may be secret: https://user:password@host/?token=...
            shown = _printable(there._replace(netloc=there.netloc.rpartition("@")[2], query="", fragment="").geturl())[:200]
            unclear.append(f"다른 주소로 보냅니다({status}, {shown}). 로그인 화면처럼 맞는 곳이면 expect_redirect_to 에 적으세요.")
    elif status not in page["expect_status"]:
        if 200 <= status < 300:
            found.append(f"로그인 없이 열립니다({status}). 바로 막으세요.")
        elif 200 in page["expect_status"]:
            unclear.append(f"열려 있어야 하는데 답이 {status}입니다. 방화벽이 이 컴퓨터를 막았다면 다른 결과도 믿을 수 없습니다.")
        else:
            unclear.append(f"예상하지 않은 답입니다({status}). 로그인하지 않은 브라우저로 직접 열어 보세요.")
    hidden = [str(number) for number, text in enumerate(texts, 1) if _shows(body, text)]
    if hidden:
        found.append(f"보이면 안 되는 글자가 보입니다(must_not_contain 의 {', '.join(hidden)}번째).")
    # With every status: a page that forgets to stop after its redirect to the login sends its content along.
    # As ASCII: these rules only know digits and Latin letters, and a Korean letter right beside a number hides it
    for finding in audit_text_pii_and_opsec(body.decode("ascii", "replace")):
        label, _, count = finding.partition(":count=")
        if label in PERSONAL:
            found.append(f"{PERSONAL[label]} {count}개가 보입니다.")
    if (texts or status == 200) and not complete:
        unclear.append("답이 너무 크거나 느리거나 압축돼 있어 내용을 다 보지 못했습니다.")
    level = OPEN if found else UNKNOWN if unclear else OK
    return level, " ".join(found + unclear) or f"예상대로입니다({status})."


def check_page(page: dict, allowed_hosts: Collection[str], timeout: float = PAGE_SECONDS) -> tuple[str, str]:
    """Visit one page and judge the answer. No answer is unknown, never a pass."""
    address = allowed_url(page["url"], allowed_hosts)
    try:
        return judge_page(page, *fetch(address, timeout))
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", exc)
        return UNKNOWN, f"인증서를 믿을 수 없어 열지 않았습니다. 만료일, 이름, 중간 인증서를 확인하세요({reason})."
    except (OSError, http.client.HTTPException, ValueError) as exc:  # ValueError: a malformed name or redirect
        return UNKNOWN, f"답을 받지 못했거나 읽을 수 없습니다({type(exc).__name__}). 주소와 인터넷 연결을 확인하세요."


def check_port(host: str, port: int, allowed_hosts: Collection[str], timeout: float = PORT_SECONDS) -> tuple[str, str]:
    """Knock on a port that must be closed. A connection is the finding."""
    _need(host.lower() in allowed_hosts, f"allowed_hosts 에 없는 주소입니다: {host}")
    try:
        socket.create_connection((host, port), timeout, all_errors=True).close()
        return OPEN, "인터넷에서 연결됩니다. 방화벽에서 꼭 필요한 주소(사무실, 우리 서버)만 남기고 막으세요."
    except ExceptionGroup as group:  # one error for each address of the host
        # Many Linux firewalls refuse with "no route to host" (EHOSTUNREACH)
        if all(isinstance(e, (ConnectionRefusedError, TimeoutError)) or e.errno == errno.EHOSTUNREACH for e in group.exceptions):
            return OK, "닫혀 있습니다."
        return UNKNOWN, "이 컴퓨터에서는 확인할 수 없습니다. 다른 인터넷 연결로 다시 하세요."
    except (OSError, UnicodeError):
        return UNKNOWN, "이름에 해당하는 서버를 찾지 못했습니다. host 를 확인하세요."


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="우리 서비스를 밖에서, 로그인 없이 확인합니다. 배포할 때마다 실행하세요.")
    ap.add_argument("config", metavar="설정파일", help="templates/sme-ops/outside-check.example.json 을 복사해 고친 파일")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("설정 파일 하나를 적어야 합니다. --help 를 붙이면 사용법이 나옵니다.", file=sys.stderr)
        raise
    try:
        config = read_config(pathlib.Path(args.config).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        reason: object = exc
        if isinstance(exc, OSError):
            reason = f"읽을 수 없습니다: {args.config}"
        elif isinstance(exc, UnicodeDecodeError):
            reason = "UTF-8 로 저장하세요."
        print(f"확인하지 못했습니다. 설정 파일을 고친 뒤 다시 하세요. {reason}", file=sys.stderr)
        return 2

    levels = []

    def report(name: str, level: str, text: str) -> None:
        levels.append(level)
        print(f"[{level}] {name}: {text}", flush=True)

    for page in config["pages"]:
        report(page["name"], *check_page(page, config["allowed_hosts"]))
    for entry in config["closed_ports"]:
        report(f"{entry['name']}({entry['port']})", *check_port(entry["host"], entry["port"], config["allowed_hosts"]))
    print(f"모두 {len(levels)}개 확인: " + ", ".join(f"{level} {levels.count(level)}" for level in (OK, OPEN, UNKNOWN)))
    if not any(200 in page["expect_status"] for page in config["pages"]):
        print("알림: 열려 있어야 하는 화면(expect_status 에 200)도 하나 넣으세요. 이 컴퓨터의 인터넷이 끊기거나 방화벽에 막히면 닫힌 것처럼 보입니다.")
    if levels.count(OK) == len(levels):
        return 0
    print("통과가 아닙니다. '확인 못함'도 통과가 아니니 직접 확인하세요.")
    if OPEN in levels:
        print("열리는 화면이 로그인 창뿐이면 expect_status 에 200 을 더하고, 안쪽에만 있는 글자를 must_not_contain 에 적으세요.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
