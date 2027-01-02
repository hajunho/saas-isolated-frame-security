"""Compares the scripts of YOUR OWN home page and payment page with a list you approved (Python 3.11+ stdlib).

What it checks: it opens every page that you name as three kinds of visitors (from a search engine, with a
computer, with a phone) and lists the script addresses, the scripts inside the page, embedded pages (iframes),
the places that forms are sent to, base, automatic redirects, and whether a Content-Security-Policy (CSP)
really limits the scripts. Everything that is not on the approved list is reported.

WHY: a script planted into a payment page copied the card numbers while the customers typed them. The shop
stored no card numbers and noticed nothing for months. Other pages loaded a changed script of another company,
or showed a fake "are you human" page, but only to visitors who came from a search engine.

    python page_script_check.py page-scripts.json --approve    (shows everything, asks, writes the list)
    python page_script_check.py page-scripts.json              (every day, and after every release)

Start with templates/sme-ops/page-scripts.example.json. The list is written beside it as
page-scripts.approved.json. Keep both away from the web server. Approve right after a release that you trust:
the list of an infected page calls the infection normal. Scripts of other companies are only downloaded from
the hosts in script_hosts. It looks like an ordinary visitor in your access log, because planted pages hide
from visitors that look like a tool.

Exit code: 0 = as approved, 1 = something is different or could not be checked, 2 = wrong settings or no list.

Honest limit: it does not run JavaScript, so a script that is loaded by another script stays invisible; the
browser has to guard that, with the CSP and its reports (templates/nginx/checkout-csp.conf). It has no login
and no shopping cart, and it sees a planted page only if that is shown to one of its three visits. It does not
see changes inside the server (file_integrity.py does). Of scripts that differ on every visit it does not
compare the long tokens, dates and numbers. The content of a script is downloaded once, as a computer, and only
from the hosts that you list. A planted page can make the HTML reader of an old Python run for hours, so use a
Python with all updates and treat a run that does not end as a finding.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import pathlib
import re
import ssl
import string
import sys
import time
from email.message import Message
from html.parser import HTMLParser
from typing import Collection, Iterable, NamedTuple
from urllib.parse import SplitResult, quote, urljoin, urlsplit

from outside_check import (
    DEFAULT_UA, OK, PAGE_SECONDS, UNKNOWN, _entries, _is_text, _need, _once, _printable, allowed_url,
)

DANGER, WARNING = "위험", "주의"
MAX_PAGES, MAX_SCRIPTS = 50, 300
MAX_BYTES = 5 * 1024 * 1024

_BROWSER = {"Accept": "text/html,*/*;q=0.8", "Accept-Language": "ko-KR,ko;q=0.9", "User-Agent": DEFAULT_UA}
_PHONE = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
# The search engine comes first: many planted pages are shown only once to the same address
VISITORS = {
    "검색에서 온 방문자": {**_BROWSER, "Referer": "https://www.google.com/"},
    "컴퓨터": _BROWSER,
    "휴대전화": {**_BROWSER, "User-Agent": _PHONE},
}
KINDS = {
    "script": "스크립트",
    "inline": "화면 안에 적힌 스크립트",
    "handler": "버튼이나 그림에 붙은 스크립트",
    "comment": "주석이나 글자 안에 숨은 태그",
    "frame": "끼워 넣은 화면(iframe)",
    "form": "입력한 내용을 보내는 곳",
    "base": "주소의 기준(base)",
    "refresh": "자동으로 옮겨 가는 곳",
    "redirect": "다른 주소로 보내는 곳",
    "csp": "스크립트를 제한하는 CSP",
}
CSP = "csp on"
_DATA_TYPES = {"application/json", "application/ld+json", "text/template"}  # the browser does not run these
_HIDDEN = re.compile(r"""<(script|i?frame|object|embed|form|base|meta)\b|<[^<]*[\s"'/](on[a-z]+|formaction)\s*=""", re.IGNORECASE)

Items = dict[str, str]  # "kind value" -> the address, or the beginning of the code for the person who approves


class Answer(NamedTuple):
    status: int
    headers: Message
    body: bytes
    complete: bool


def get(address: SplitResult, headers: dict[str, str], timeout: float = PAGE_SECONDS) -> Answer:
    """One GET like outside_check.fetch(), but with our own headers, and it returns those of the server."""
    if address.scheme == "https":
        port = 443 if address.port is None else address.port
        connection = http.client.HTTPSConnection(address.hostname, port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(address.hostname, 80 if address.port is None else address.port, timeout=timeout)
    target = _printable((address.path or "/") + (f"?{address.query}" if address.query else ""))
    deadline = time.monotonic() + timeout
    with contextlib.closing(connection):
        connection.request("GET", target, headers={**headers, "Connection": "close"})
        with connection.getresponse() as response:
            size, body, ended = response.length, bytearray(), False
            with contextlib.suppress(OSError, http.client.HTTPException):  # the status counts also without an end
                while len(body) <= MAX_BYTES and time.monotonic() < deadline:
                    chunk = response.read1(65536)
                    if not chunk:
                        ended = size is None or len(body) == size
                        break
                    body += chunk
            plain = response.getheader("Content-Encoding", "identity").lower() == "identity"
            return Answer(response.status, response.headers, bytes(body[:MAX_BYTES]), ended and plain)


def visit(url: str, hosts: Collection[str], headers: dict[str, str]) -> Answer | str:
    """get(), or a sentence that says why there is no answer."""
    try:
        return get(allowed_url(url, hosts), headers)
    except ssl.SSLCertVerificationError as exc:
        return f"인증서를 믿을 수 없어 열지 않았습니다({exc.verify_message})."
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return f"답을 받지 못했거나 읽을 수 없습니다({type(exc).__name__})."


# ---------------------------------------------------------------------------
# 1. What is in a page
# ---------------------------------------------------------------------------
def absolute(base: str, value: str) -> str:
    """The address that a browser would open: it drops line breaks and takes \\ for /."""
    value = re.sub(r"[\t\r\n]", "", value).strip("".join(map(chr, range(33)))).replace("\\", "/")
    value = re.sub(r"^(https?:)?/{3,}", r"\1//", value, flags=re.IGNORECASE)
    # Java servers put the session into every address when a visitor comes without a cookie
    value = re.sub(r";jsessionid=[^?#]*", "", value, flags=re.IGNORECASE)
    with contextlib.suppress(ValueError):
        value = urljoin(base, value)
    return quote(value, safe=string.punctuation, errors="surrogateescape")


def host_of(address: str) -> str:
    try:
        parts = urlsplit(address)
        return parts.hostname or f"{parts.scheme}:"  # data: and blob: have no host
    except ValueError:
        return address


def _loose(code: str) -> str:
    """Code without long tokens and numbers, which differ on every visit. Addresses and short names stay."""
    code = re.sub(r"""(["'`])([A-Za-z0-9+/=_-]{16,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\1""", '"0"', code)  # eyJ: a signed token (JWT)
    code = re.sub(r"\b\d{4}-\d\d-\d\dT\d[\d:.]*", "0", code)
    return re.sub(r"(?<![\w./])\d+(?![\w./])", "0", code)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


class PageReader(HTMLParser):
    """Collects what can run code or send the customer's input somewhere. `found`: exact item -> (loose item, note)."""

    def __init__(self, url: str) -> None:
        super().__init__()
        self.base = url
        self.found: dict[str, tuple[str, str]] = {}
        self.policies: list[str] = []
        self.script: list[str] | None = None

    def address(self, kind: str, value: str) -> None:
        full = absolute(self.base, value)
        # common.js?v=<now>, pay?token=<random>: only a long number or token that is a whole value may differ
        self.found[f"{kind} {full}"] = (f"{kind} " + re.sub(r"(?<=[?&=])(\d{8,}|[\w%-]{16,})(?=&|$)", "0", full), full)

    def code(self, kind: str, text: str) -> None:
        if text := text.strip():
            exact, loose = f"{kind} {_digest(text)}", f"{kind} ~{_digest(_loose(text))}"
            note = "".join(c if c.isprintable() else " " for c in text[:80])
            # Handlers repeat for every product and carry its number, so they are always compared loosely
            self.found[loose if kind == "handler" else exact] = (loose, note)

    def hidden(self, text: str) -> None:
        """A browser may see a tag where Python sees only text, for example behind an odd end tag or inside SVG."""
        if match := _HIDDEN.search(text):
            self.code("comment", text[match.start():])

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        have: dict[str, str] = {}
        for name, value in attrs:
            have.setdefault(name, value or "")  # like a browser: the first of two counts
        for name, value in have.items():
            if name.startswith("on") or "javascript:" in re.sub(r"[\x00-\x20]", "", value).lower():
                self.code("handler", value)
            elif name != "srcdoc":
                self.hidden(value)
        if tag == "script":
            self.end_script()
            if have.get("type", "").strip().lower() not in _DATA_TYPES:
                self.script = []
                for name in {"src", "href", "xlink:href"} & have.keys():  # href: inside of SVG
                    self.address("script", have[name])
        elif tag in ("iframe", "frame", "embed", "object"):
            for name in {"src", "data"} & have.keys():
                self.address("frame", have[name])
            self.code("inline", have.get("srcdoc", ""))
        elif tag == "form" and "action" in have:
            self.address("form", have["action"])
        elif tag == "base" and "href" in have:
            self.address("base", have["href"])
            self.base = absolute(self.base, have["href"])
        elif tag == "meta":
            # Single spaces: the pattern below would need hours for a long row of them
            rule, content = have.get("http-equiv", "").strip().lower(), re.sub(r"\s+", " ", have.get("content", ""))
            if rule == "content-security-policy":
                self.policies.append(content)
            elif rule == "refresh" and (target := re.match(r"[\s\d.]*[;,\s]+(?:url\s*=\s*)?['\"]?\s*(\S.*)", content, re.IGNORECASE)):
                self.address("refresh", target[1].rstrip("'\" "))
        if "formaction" in have:
            self.address("form", have["formaction"])

    handle_startendtag = handle_starttag  # <script/> is an open tag for a browser

    def handle_data(self, data: str) -> None:
        if self.script is not None:
            self.script.append(data)
        else:
            self.hidden(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.end_script()

    def end_script(self) -> None:
        self.code("inline", "".join(self.script or ()))
        self.script = None

    def handle_comment(self, data: str) -> None:
        """A browser may end a comment earlier than Python does, so tags inside one are not ignored."""
        if "<" in data:
            self.code("comment", data)

    handle_decl = handle_pi = unknown_decl = handle_comment

    def close(self) -> None:
        rest = self.rawdata  # Python may drop the part behind an open quote or an odd end tag without a word
        super().close()
        self.hidden(rest)

    def parse_endtag(self, i: int) -> int:
        """An end tag inside <noscript> may hold, in quotes, what a browser reads as the next tags."""
        end = super().parse_endtag(i)
        self.hidden(self.rawdata[i:max(i, end)])
        return end


def limits_scripts(policies: Iterable[str]) -> bool:
    """True if one of the policies lets only named scripts run. The browser obeys all of them."""
    return any(map(_is_strict, policies))


def _is_strict(policy: str) -> bool:
    rules: dict[str, list[str]] = {}
    for part in policy.lower().split(";"):
        if words := part.split():
            rules.setdefault(words[0], words[1:])  # the first one counts
    for name in ("script-src-elem", "script-src-attr"):
        sources = next((rules[key] for key in (name, "script-src", "default-src") if key in rules), ["*"])
        if "'strict-dynamic'" in sources:
            continue  # the browser ignores hosts and 'unsafe-inline' then
        if "'unsafe-inline'" in sources and not any(re.match(r"'(nonce|sha\d+)-", source) for source in sources):
            return False
        if any(re.fullmatch(r"(https?|data|blob):|(https?://)?\*(\.[a-z]+)?(:[\d*]+)?/?", source) for source in sources):
            return False
    return True


def read_page(url: str, answer: Answer) -> dict[str, tuple[str, str]]:
    """List the items of one answer. ValueError if the page cannot be read completely."""
    _need(answer.status == 200, f"화면이 열리지 않습니다({answer.status}). 로그인 없이 열리는 주소를 적으세요.")
    _need(answer.complete and b"\0" not in answer.body, "답이 너무 크거나 느리거나 압축돼 있어 내용을 다 보지 못했습니다.")
    reader = PageReader(url)
    try:
        reader.feed(answer.body.decode("utf-8", "surrogateescape"))  # keeps the bytes of EUC-KR as they are
        reader.close()
    except AssertionError:  # html.parser gives up on some broken declarations
        raise ValueError("화면의 HTML 이 깨져 있어 읽지 못했습니다.") from None
    headers = ",".join(answer.headers.get_all("Content-Security-Policy", [])).split(",")
    if limits_scripts(headers + reader.policies):
        reader.found[CSP] = (CSP, "")
    return reader.found


# ---------------------------------------------------------------------------
# 2. One page, seen by all visitors
# ---------------------------------------------------------------------------
def settle(pages: dict[str, dict[str, tuple[str, str]]], known: Collection[str]) -> dict[str, Items]:
    """Use the loose form only for an item whose exact form differs between the visitors while the loose one does not.
    `known`: approved items. An item that was approved in one form keeps it, also when three quick visits look the same."""
    everywhere = set.intersection(*(set(found) for found in pages.values())) if pages else set()
    similar = set.intersection(*({loose for loose, _ in found.values()} for found in pages.values())) if pages else set()

    def is_exact(exact: str, loose: str) -> bool:
        return exact in known or loose not in known and (exact in everywhere or loose not in similar)
    return {who: {exact if is_exact(exact, loose) else loose: note for exact, (loose, note) in found.items()} for who, found in pages.items()}


def look(url: str, hosts: Collection[str], known: Collection[str]) -> tuple[dict[str, Items], list[str]]:
    """Open a page as every visitor. Returns ({visitor: items}, [what could not be read])."""
    pages, redirects, problems = {}, {}, []
    for who, headers in VISITORS.items():
        answer = visit(url, hosts, headers)
        try:
            _need(isinstance(answer, Answer), answer)
            if 300 <= answer.status < 400:
                target = absolute(url, answer.headers.get("Location", "")).partition("?")[0]
                redirects[who] = {f"redirect {target}": target}
            else:
                pages[who] = read_page(url, answer)
        except ValueError as exc:
            problems.append(f"{who}: {exc}")
    if redirects and not pages:
        problems.append(f"다른 주소로만 보냅니다({', '.join(sorted({t for r in redirects.values() for t in r.values()}))}). 마지막에 열리는 주소를 적으세요.")
    return settle(pages, known) | redirects, problems


def read_scripts(page: dict, seen: dict[str, Items], hosts: Collection[str], cache: dict[str, str]) -> tuple[Items, list[str]]:
    """Download the scripts of a page. Returns ({item: SHA-256}, [what could not be read]). `cache`: address -> SHA-256 or ''."""
    contents, problems = {}, []
    for item, address in sorted({pair for items in seen.values() for pair in items.items() if pair[0].startswith("script ")}):
        if address.lower().startswith("data:"):
            continue  # the address is the content
        if host_of(address) not in hosts:
            if page["payment"]:
                problems.append(f"다른 회사 스크립트의 내용을 보지 못했습니다: {address}. 아는 곳이면 script_hosts 에 {host_of(address)} 를 적으세요.")
            continue
        if address not in cache and len(cache) < MAX_SCRIPTS:
            # As a browser does it: a changed script may show itself only to visitors who come from a page
            answer = visit(address, hosts, {**_BROWSER, "Accept": "*/*", "Referer": urljoin(page["url"], "/")})
            good = isinstance(answer, Answer) and answer.status == 200 and answer.complete
            cache[address] = hashlib.sha256(answer.body).hexdigest() if good else ""
        if digest := cache.get(address):
            contents[item] = digest
        else:
            problems.append(f"스크립트를 받지 못했습니다: {address}. 쓰지 않는 것이면 화면에서 지우세요.")
    return contents, problems


def compare(page: dict, seen: dict[str, Items], contents: Items, approved: dict, own_hosts: Collection[str]) -> list[tuple[str, str]]:
    """Every difference to the approved list as (위험 | 주의, explanation). `approved`: {"seen": ..., "contents": ...}."""
    findings = []
    before = approved["seen"]
    old_hosts = {*own_hosts, *(host_of(i.partition(" ")[2]) for items in before.values() for i in items if i.startswith(("script ", "frame ")))}
    opened = [items for items in seen.values() if not any(i.startswith("redirect ") for i in items)]
    notes = {item: note for items in seen.values() for item, note in items.items()}
    for item in sorted(notes):
        new_for = [who for who, items in seen.items() if item in items and item not in before.get(who, {})]
        kind, _, value = item.partition(" ")
        if not new_for:
            if kind == "script" and contents.get(item) != approved["contents"].get(item) and item in contents:
                findings.append((DANGER if page["payment"] else WARNING, f"스크립트의 내용이 바뀌었습니다: {notes[item]}"))
            continue
        for_some = not all(item in items for items in opened)
        new_host = kind in ("script", "frame") and host_of(value) not in old_hosts
        serious = page["payment"] or for_some or new_host or kind in ("form", "base", "refresh", "redirect")
        level = DANGER if serious and item != CSP else WARNING
        text = f"목록에 없는 {KINDS[kind]}: {notes[item] or '새로 생겼습니다'}"
        if kind == "redirect":
            text += " (그 주소도 pages 에 적어야 확인합니다)"
        findings.append((level, text + (f" (일부 방문자에게만 보입니다: {', '.join(new_for)})" if for_some else "")))
    gone = sorted({item for who in seen for item in before.get(who, {}) if item not in seen[who]})
    if CSP in gone:
        findings.append((DANGER if page["payment"] else WARNING, "스크립트를 제한하던 CSP 가 없어졌거나 느슨해졌습니다."))
    if gone := [f"{KINDS[i.partition(' ')[0]]} {next(b[i] for b in before.values() if i in b)}" for i in gone if i != CSP]:
        more = f" 외 {len(gone) - 3}개" if len(gone) > 3 else ""
        findings.append((WARNING, f"승인한 것이 보이지 않습니다: {', '.join(gone[:3])}{more}"))
    return findings


# ---------------------------------------------------------------------------
# 3. Files and command line
# ---------------------------------------------------------------------------
def _json(text: str) -> dict:
    try:
        data = json.loads(text, object_pairs_hook=_once)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 형식이 잘못됐습니다({exc.lineno}번째 줄 근처).") from None
    except RecursionError:  # thousands of brackets
        raise ValueError("괄호가 너무 많이 겹쳐 있습니다.") from None
    _need(isinstance(data, dict), "맨 바깥은 { } 여야 합니다.")
    return data


def read_config(text: str) -> dict:
    config = _json(text)
    known = {"allowed_hosts", "script_hosts", "pages"}
    _need(config.keys() <= known, f"설정에는 {', '.join(sorted(known))} 만 쓸 수 있습니다.")
    hosts = {}
    for key in ("allowed_hosts", "script_hosts"):
        names = config.get(key, [])
        _need(isinstance(names, list) and all(map(_is_text, names)), f"{key} 는 주소의 목록이어야 합니다.")
        hosts[key] = {name.lower() for name in names}
    pages = _entries(config, "pages", MAX_PAGES, {"name", "url", "payment"}, set())
    _need(pages, "확인할 pages 가 없습니다.")
    for number, page in enumerate(pages, 1):
        try:
            _need(_is_text(page["url"]), "url 이 비어 있습니다.")
            allowed_url(page["url"], hosts["allowed_hosts"])
            _need(isinstance(page["payment"], bool), "payment 에는 true(카드번호나 비밀번호를 입력하는 화면)나 false 를 적으세요.")
        except ValueError as exc:
            raise ValueError(f"pages {number}번째: {exc}") from None
    _need(len({page["url"] for page in pages}) == len(pages), "pages 에 같은 url 이 두 번 있습니다.")
    return {**hosts, "pages": pages}


def read_approved(text: str) -> dict[str, dict]:
    """{url: {"seen": {visitor: items}, "contents": items}}. Anything else is refused: it must not pass as "no change"."""
    def is_items(value: object) -> bool:
        return isinstance(value, dict) and all(isinstance(note, str) and item.partition(" ")[0] in KINDS for item, note in value.items())

    pages = _json(text)
    for entry in pages.values():
        _need(isinstance(entry, dict) and entry.keys() == {"seen", "contents"} and is_items(entry["contents"])
              and isinstance(entry["seen"], dict) and all(map(is_items, entry["seen"].values())), "승인한 목록이 깨졌습니다.")
    return pages


def _read(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        raise ValueError(f"읽을 수 없습니다: {path}") from None
    except UnicodeDecodeError:
        raise ValueError(f"UTF-8 로 저장하세요: {path}") from None


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="홈페이지와 결제 화면의 스크립트가 승인한 목록과 같은지 확인합니다.")
    ap.add_argument("config", metavar="설정파일", help="templates/sme-ops/page-scripts.example.json 을 복사해 고친 파일")
    ap.add_argument("--approve", action="store_true", help="달라진 것을 보여 주고, 물어본 뒤 승인한 목록으로 저장합니다")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("설정 파일 하나를 적어야 합니다. --help 를 붙이면 사용법이 나옵니다.", file=sys.stderr)
        raise
    path = pathlib.Path(args.config)
    reading, list_path = path, path.with_suffix(".approved.json")
    try:
        config = read_config(_read(path))
        reading = list_path
        approved = {} if args.approve and not list_path.exists() else read_approved(_read(list_path))
    except ValueError as exc:
        print(f"확인하지 못했습니다({reading.name}). {exc}", file=sys.stderr)
        if not list_path.exists():
            print("승인한 목록이 아직 없으면 --approve 를 붙여 한 번 실행하세요.", file=sys.stderr)
        elif reading == list_path:
            print("보관해 둔 사본으로 되돌리세요. 사본이 없으면 이 파일을 지우고 --approve 로 다시 만드세요.", file=sys.stderr)
        return 2

    levels, current, cache = [], {}, {}
    own = config["allowed_hosts"]
    for page in config["pages"]:
        url = page["url"]
        old = approved.get(url, {"seen": {}, "contents": {}})
        seen, problems = look(url, own, {item for items in old["seen"].values() for item in items})
        contents, unread = read_scripts(page, seen, own | config["script_hosts"], cache)
        current[url] = {"seen": seen, "contents": contents}
        findings = [(UNKNOWN, text) for text in problems + unread]
        if url in approved or args.approve:
            findings += compare(page, seen, contents, old, own)
        else:
            findings.append((UNKNOWN, "아직 승인하지 않은 화면입니다. --approve 를 붙여 실행하세요."))
        for level, text in findings or [(OK, "승인한 목록과 같습니다.")]:
            levels.append(level)
            # While approving, every script of a new page is "new", and a level would only frighten
            print(f"{'-' if args.approve and level != UNKNOWN else f'[{level}]'} {page['name']}: {text}", flush=True)
        others = {host_of(note) for items in seen.values() for item, note in items.items() if item.startswith("script ")}
        if args.approve and not page["payment"] and (others := others - own - config["script_hosts"] - {"data:"}):
            print(f"알림: {page['name']}에서 이 스크립트들은 주소만 비교합니다: {', '.join(sorted(others))}. 내용도 비교하려면 script_hosts 에 적으세요.")
        if page["payment"] and not all(CSP in items for items in seen.values()):
            print(f"알림: {page['name']}에 스크립트를 제한하는 CSP 가 없습니다. templates/nginx/checkout-csp.conf 를 보세요.")

    if args.approve:
        return _approve(list_path, approved, current, levels)
    print(f"모두 {len(levels)}건: " + ", ".join(f"{level} {levels.count(level)}" for level in (OK, DANGER, WARNING, UNKNOWN)))
    if levels.count(OK) == len(levels):
        return 0
    print("우리가 바꾼 것이면 --approve 로 승인하세요. 바꾼 적이 없으면 결제를 멈추고, 파일을 지우지 말고 사본과 서버 기록부터 보관하세요.")
    return 1


def _approve(path: pathlib.Path, approved: dict, current: dict, levels: list[str]) -> int:
    if UNKNOWN in levels:
        print("확인하지 못한 것([확인 못함])이 있어 저장하지 않았습니다. 고친 뒤 다시 하세요.")
        return 1
    if approved.keys() == current.keys() and levels.count(OK) == len(levels):
        print("승인한 목록과 같아 저장할 것이 없습니다.")
        return 0
    try:
        answer = input("위의 것이 모두 우리가 넣은 것이면 yes 를 입력하세요: ")
    except EOFError:  # a person has to look, not a nightly job
        answer = ""
    if answer.strip().lower() != "yes":
        print("저장하지 않았습니다.")
        return 1
    try:
        path.write_text(json.dumps(current, indent=1, sort_keys=True), encoding="ascii")
    except OSError:
        print(f"저장하지 못했습니다: {path}", file=sys.stderr)
        return 2
    print(f"저장했습니다: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
