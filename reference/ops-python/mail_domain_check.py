"""Can somebody send mail in the name of OUR domain? (Python 3.11+ stdlib)

What it checks: two public settings that let receivers refuse such mail. SPF (RFC 7208) lists the servers that may
send for a domain. DMARC (RFC 7489, since May 2026 RFC 9989) says what happens to mail that fails the check.

WHY: customers and business partners were deceived with mails that carried the address of a real company.

    python mail_domain_check.py shop.example.com [more domains] [--selector NAME]

WHO SEES WHAT: Python cannot read these settings itself, so this asks the public DNS service of Google (dns.google)
and, without a usable answer, the one of Cloudflare (cloudflare-dns.com). They learn the names that are looked up
(your domain, those above it, those in its SPF line) and, like every web site, your internet address. Nothing else.

DKIM, the signature on outgoing mail, cannot be seen from outside without the name of its key (the selector). Your
mail provider shows it, and it stands after s= in the DKIM-Signature of a mail that you sent: --selector NAME.

Exit code: 0 = everything passes, 1 = something must be repaired or could not be checked, 2 = wrong use.

Honest limit: this is only about mail with exactly your address, not about look-alike domains, text messages, calls
or a mailbox that is already taken over, and not every receiver obeys. It cannot say whether your own mail still
arrives after a stricter setting: raise the policy only when the DMARC reports are clean. Names made of macros
(%{i}) are counted, not followed. Not checked: the servers behind a and mx, the limit for lookups without an answer,
whether another domain agreed to receive your reports, and the strength of a DKIM key. Receivers that still follow
RFC 7489 look for an inherited DMARC only at the registered name (example.com), not at the names in between.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import re
import sys
import time
import urllib.request
from urllib.parse import urlencode

# Address, and whether it puts quotes around every string. Google sends the bare value (its manual still shows
# quotes): a quote there may belong to the record and break it, so such an answer goes to the second service.
RESOLVERS = [("https://dns.google/resolve", False), ("https://cloudflare-dns.com/dns-query", True)]
SECONDS, MAX_ANSWER, MAX_DOMAINS = 6.0, 512 * 1024, 20
SPF_LIMIT, COUNT_LIMIT = 10, 30  # the rule of RFC 7208, and where this tool stops counting: a loop has no end
OK, BAD, WEAK, UNKNOWN = "통과", "위험", "주의", "확인 못함"
BLANKS = " \t\r\n"  # other blanks, such as the one that comes with text copied from a web page, belong to the value
RANK = {"none": 0, "quarantine": 1, "reject": 2}

NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.(?!$)|$))+", re.A)
SPF = re.compile(r"v=spf1(?: |$)", re.I | re.A)
SETTING = re.compile(r"([a-z][\w.-]*)=(.*)", re.I | re.A)
TERM = re.compile(r"([+?~-]?)(all|include|a|mx|ptr|ip4|ip6|exists)((?:[:/].*)?)", re.I | re.A)
VALUE = re.compile(r"(?::([^/]+))?(?:/(0|[1-9]\d{0,2}))?(?://(0|[1-9]\d{0,2}))?", re.A)
MACRO = re.compile(r"%(?:[%_-]|\{[slodiphv]\d*r?[.+,/_=-]*\})", re.I | re.A)
SIZES = {"ip4": (32, 8), "ip6": (128, 16)}  # longest prefix, and the shortest one that is not "nearly everybody"
DMARC = re.compile(r"[vV][ \t]*=[ \t]*DMARC1[ \t]*(?:;|$)")


class Finding(Exception):
    """Ends a check. Its arguments are the level and the explanation."""


class NoRedirect(urllib.request.HTTPErrorProcessor):
    """Takes every answer as it is: the names go to nobody else."""
    def http_response(self, _request: object, response: http.client.HTTPResponse) -> http.client.HTTPResponse:
        return response
    https_response = http_response


def show(text: str, limit: int = 100) -> str:
    """Records are somebody else's text: no colour codes, no right-to-left tricks."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit]) + ("..." if len(text) > limit else "")


def unquote(data: str) -> str:
    """A long record comes in pieces ("first" "second") that belong together without a space (RFC 7208, 3.3)."""
    joined = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data))
    return re.sub(r"\\(?:(\d{3})|(.))", lambda m: chr(int(m[1])) if m[1] else m[2], joined)


class Dns:
    def __init__(self) -> None:
        self.known: dict[str, tuple[bool, list[str]]] = {}
        self.resolvers = list(RESOLVERS)
        self.opener = urllib.request.build_opener(NoRedirect)  # uses the proxy settings of the system

    def txt(self, name: str) -> tuple[bool, list[str]]:
        """(whether the name exists, its TXT records). No answer and an error are a Finding, never "missing"."""
        if name in self.known:
            return self.known[name]
        reason = "조회 서비스 두 곳에서 쓸 수 있는 답을 받지 못했습니다. 인터넷 연결과 회사 방화벽을 확인하고 다시 하세요."
        for resolver in tuple(self.resolvers):
            try:
                status, texts = self._ask(*resolver, name)
            except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError, AttributeError, RecursionError):
                self.resolvers.sort(key=resolver.__eq__)  # ask the other one first from now on: this one may be blocked
                continue
            if status in (0, 3):  # 3 = NXDOMAIN, there is no such name
                self.known[name] = status == 0, texts
                return self.known[name]
            reason = f"{name} 의 DNS가 오류({'SERVFAIL' if status == 2 else status})로 답했습니다. 계속되면 도메인을 관리하는 업체에 물어보세요."
        raise Finding(UNKNOWN, reason)

    def _ask(self, address: str, quoted: bool, name: str) -> tuple[int, list[str]]:
        headers = {"Accept": "application/dns-json", "User-Agent": "mail-domain-check"}
        request = urllib.request.Request(f"{address}?{urlencode({'name': name, 'type': 'TXT'})}", headers=headers)
        deadline, body = time.monotonic() + SECONDS, b""
        with self.opener.open(request, timeout=SECONDS) as response:
            while chunk := response.read1(65536):
                body += chunk
                if response.status != 200 or len(body) > MAX_ANSWER or time.monotonic() > deadline:
                    raise ValueError("an error page, too large or too slow")
        answer = json.loads(body)
        rows = [row["data"] for row in answer.get("Answer", []) if row["type"] == 16]  # others: the way through an alias
        if type(answer["Status"]) is not int or answer["TC"] or answer["Question"][0]["name"].rstrip(".").lower() != name:
            raise ValueError("cut off, or the answer to another question")
        if any(row.startswith('"') != quoted for row in rows):
            raise ValueError("unclear quotes")
        return answer["Status"], [unquote(row) if quoted else row for row in rows]


def is_name(text: str) -> bool:
    return "." in text and bool(NAME.fullmatch(text)) and not re.search(r"\.\d+$", text)


def is_target(text: str) -> bool:
    """A name in an SPF line (RFC 7208, 7.1). It may hold macros, and it is never a numeric address."""
    return is_name(MACRO.sub("x", text).lower().removesuffix(".")) or bool(MACRO.fullmatch(text))


def nearly_everybody(kind: str, value: str) -> bool:
    """Whether the range behind this word of an SPF line is a large part of the internet. ValueError = written wrongly."""
    match = VALUE.fullmatch(value)
    target, first, second = match.groups() if match else ("", "", "")
    if kind in ("ip4", "ip6"):
        (ipaddress.IPv4Address if kind == "ip4" else ipaddress.IPv6Address)(target or "")
        wrong = second or "%" in target
    else:
        wrong = (kind == "all" or not is_target(target)) if target else kind in ("include", "exists")
        wrong = wrong or kind not in ("a", "mx") and (first or second)
    prefixes = [(int(text), SIZES[family]) for text, family in ((first, "ip6" if kind == "ip6" else "ip4"), (second, "ip6")) if text]
    if not match or not kind or wrong or any(prefix > longest for prefix, (longest, _) in prefixes):
        raise ValueError("not allowed by RFC 7208")
    return any(prefix < usual for prefix, (_, usual) in prefixes)


class Spf:
    """Follows an SPF line through its includes and counts the lookups, as for a server that is not listed."""

    def __init__(self, dns: Dns) -> None:
        self.dns, self.count, self.macro = dns, 0, False
        self.hole = ""  # the name whose line lets everybody send
        self.unclear: Finding | None = None

    def ending(self, name: str, own: bool = False) -> str:
        """What happens to servers that are not listed: - ~ ? or + (everybody may send); "" = not known."""
        name = name.lower().removesuffix(".")
        if "%" in name or self.count > COUNT_LIMIT:
            return ""
        try:
            texts = self.dns.txt(name)[1]
        except Finding as exc:
            self.unclear = exc  # the rest may still hold a clear mistake
            return ""
        records, where = [text for text in texts if SPF.match(text)], "" if own else f"SPF 줄이 불러오는 {name} 에 "
        if len(records) > 1:
            raise Finding(BAD, f"{where}SPF 줄이 {len(records)}개라 모두 무시됩니다. " + ("하나로 합치세요." if own else "그 회사에 알리세요."))
        if not records and where:
            raise Finding(BAD, f"{where}SPF가 없어 우리 줄까지 무효입니다. 쓰지 않는 서비스면 지우고, 쓰면 그 회사의 안내를 다시 보세요.")
        if not records:
            www = " 메일 주소에 www. 가 없으면 www. 를 빼고 다시 확인하세요." if name.startswith("www.") else ""
            raise Finding(BAD, f"SPF가 없거나 맨 앞이 v=spf1 과 빈칸이 아닙니다. 메일 회사가 안내한 값을 도메인 관리 화면(DNS)에 TXT로 넣으세요.{www}")
        return self._read(name, where, [term for term in records[0].split(" ")[1:] if term])

    def _read(self, name: str, where: str, terms: list[str]) -> str:
        settings, parsed, open_to_all = {}, [], False
        for term in terms:  # one mistake anywhere makes the whole line invalid, so all of it is read first
            setting, match = SETTING.fullmatch(term), TERM.fullmatch(term)
            key = setting[1].lower() if setting else ""
            try:
                if key in ("redirect", "exp"):
                    if key in settings or not is_target(setting[2]):
                        raise ValueError("twice, or not a name")
                    settings[key] = setting[2]
                elif not setting:  # other names with = are ignored
                    sign, kind, value = match.groups() if match else ("", "", "")
                    parsed.append((sign or "+", kind.lower(), value, nearly_everybody(kind.lower(), value)))
            except ValueError:
                repair = "그 회사에 알리세요." if where else "오타와 빈칸을 고치세요. 숫자로 된 주소 앞에는 ip4: 를 씁니다."
                raise Finding(BAD, f"{where}잘못 쓴 곳이 있어 SPF 줄 전체가 무효입니다: {show(term)} . {repair}") from None
        for sign, kind, value, everybody in parsed:
            if kind == "all":  # nothing after it counts, and no redirect either
                self.hole = name
                return "?" if open_to_all and sign != "+" else sign
            self.count += kind not in ("ip4", "ip6")
            self.macro |= "%" in value
            if kind == "include":
                everybody = self.ending(value[1:]) == "+"
            elif everybody:
                self.hole = name
            if kind == "exists" and sign == "+" and not re.search(r"%\{[ip]", value, re.I):
                self.unclear = Finding(UNKNOWN, f"SPF에 있는 exists{show(value)} 는 보내는 서버를 가리지 않아 누구나 통과할 수 있습니다. "
                                                "메일 회사에 필요한 항목인지 물어보고, 아니면 지우세요.")
            if everybody and sign == "+":
                return "+"
            open_to_all |= everybody and sign == "?"
        redirect = settings.get("redirect", "")
        self.count += bool(redirect)
        if "%" in redirect:
            self.unclear = Finding(UNKNOWN, "redirect 에 메일마다 달라지는 이름(매크로)이 있어 따라갈 수 없습니다. 메일 회사에 물어보세요.")
        end = self.ending(redirect) if redirect else "?"
        return "?" if open_to_all and end in ("-", "~") else end


def judge_spf(dns: Dns, domain: str) -> tuple[str, str]:
    spf = Spf(dns)
    end = spf.ending(domain, own=True)
    if end == "+":
        if spf.hole != domain:
            return BAD, (f"SPF 줄이 불러오는 {spf.hole} 때문에 인터넷의 거의 모든 서버가 우리 이름으로 보낼 수 있습니다. "
                         "우리 줄에서 그 서비스로 이어지는 include 나 redirect 를 지우고 그 회사에 알리세요.")
        return BAD, ("인터넷의 모든 서버나 아주 많은 서버가 우리 이름으로 보내도 된다고 적혀 있습니다(+all 이거나 /0 처럼 너무 넓은 범위). "
                     "그 부분을 지우고 끝을 ~all 로 두세요.")
    if spf.count > SPF_LIMIT:
        many = f"{COUNT_LIMIT}번이 넘습니다(서로를 끝없이 부를 수도 있음)" if spf.count > COUNT_LIMIT else f"{spf.count}번입니다"
        return BAD, (f"SPF 줄을 읽으려고 DNS를 다시 찾는 횟수가 {many}. {SPF_LIMIT}번을 넘으면 줄 전체가 무효가 됩니다. "
                     "쓰지 않는 서비스의 include 부터 지우세요.")
    if spf.unclear:
        raise spf.unclear
    if end == "?":
        return WEAK, ("적지 않은 서버를 어떻게 할지 정하지 않았습니다(?all 이거나, ? 가 붙은 너무 넓은 범위가 있거나, all 이 없음). "
                      "보내는 곳을 모두 적은 뒤 끝을 ~all 로 두세요.")
    macro = " 메일마다 달라지는 이름(매크로)이 있어 그 안은 보지 못했습니다." if spf.macro else ""
    return OK, (f"적지 않은 서버의 메일은 {'거절해도 된다' if end == '-' else '의심하라'}고 적혀 있습니다({end}all). "
                f"DNS를 다시 찾는 횟수 {'적어도 ' if spf.macro else ''}{spf.count}번(한도 {SPF_LIMIT}번).{macro}")


def read_tags(record: str, where: str = "") -> dict[str, str]:
    """v=DMARC1; p=none; ... A name that appears twice makes the whole list invalid (RFC 6376, 3.2)."""
    parts = (part.partition("=") for part in record.split(";") if part.strip(BLANKS))
    pairs = [(name.strip(BLANKS).lower(), value.strip(BLANKS)) for name, _, value in parts]
    if len(dict(pairs)) != len(pairs):
        raise Finding(BAD, f"{where}같은 항목이 두 번 있어 무효입니다. 하나만 남기세요.")
    return dict(pairs)


def read_dmarc(dns: Dns, name: str) -> dict[str, str] | None:
    records = [text for text in dns.txt(f"_dmarc.{name}")[1] if DMARC.match(text)]
    if len(records) > 1:
        raise Finding(BAD, f"_dmarc.{name} 에 DMARC 줄이 {len(records)}개라 모두 무시됩니다. 하나만 남기세요.")
    return read_tags(records[0], f"_dmarc.{name} 에 ") if records else None


def parent_dmarc(dns: Dns, domain: str) -> tuple[str, dict[str, str]] | None:
    """The record above that counts (RFC 9989, 4.10): the highest one, but psd=n ends the search. psd=y marks a public
    ending such as co.kr: then only the name directly below it can speak for the company, and otherwise the ending does."""
    labels, best, broken = domain.split("."), None, None
    for first in range(max(1, len(labels) - 7), len(labels)):
        name = ".".join(labels[first:])
        try:
            tags = read_dmarc(dns, name)
        except Finding as exc:
            if exc.args[0] == UNKNOWN:
                raise
            broken = exc  # receivers skip it and go on upwards
            continue
        if tags:
            psd = tags.get("psd", "").lower()
            if not (best and psd == "y" and best[0] == ".".join(labels[first - 1:])):
                best = name, tags
            if psd in ("y", "n"):
                break
    if broken and not best:
        raise broken
    return best


def is_public(name: str, tags: dict[str, str]) -> bool:
    return "." not in name or tags.get("psd", "").lower() == "y"


def judge_dmarc(dns: Dns, domain: str) -> tuple[str, str]:
    own = read_dmarc(dns, domain)
    source, tags = (domain, own) if own else parent_dmarc(dns, domain) or ("", {})
    if not tags:
        return BAD, (f"DMARC가 없거나 맨 앞이 v=DMARC1; 과 똑같지 않아 가짜 메일을 막을 기준이 없습니다. _dmarc.{domain} 에 TXT로 "
                     "v=DMARC1; p=none; rua=mailto:보고서받을주소 를 넣고, 보고서를 보며 올리세요.")
    asked = {tag: tags[tag].lower() for tag in ("p", "sp", "np") if tag in tags}
    for tag in ("p", *asked):
        if asked.get(tag) not in RANK:
            return BAD, f"_dmarc.{source} 의 {tag} 값이 없거나 틀려서 아무것도 막지 못합니다. none, quarantine, reject 가운데 하나로 고치세요."
    tag, psd, weak = "p" if own or "sp" not in asked else "sp", tags.get("psd", "").lower(), []
    policy, below = asked[tag], min(asked.get("sp", asked["p"]), asked.get("np", "reject"), key=RANK.__getitem__)
    if policy == "none":
        weak.append(f"지켜보기만 하고 아무것도 막지 않습니다({tag}=none). 보고서에서 정상 메일이 모두 통과하면 quarantine, 그다음 reject 로 올리세요.")
    elif tags.get("t", "").lower() == "y":
        weak.append(f"시험 상태(t=y)라 {policy} 보다 한 단계 약하게 다룹니다. 보고서가 깨끗하면 t=y 를 지우세요.")
    elif re.fullmatch(r"\d\d?", tags.get("pct", "")):  # RFC 9989 dropped pct, older receivers still obey it
        weak.append(f"일부 메일에만 적용하라고 적혀 있습니다(pct={int(tags['pct'])}). 보고서가 깨끗하면 pct 를 지우세요.")
    # sp and np only count in the top record of a company (RFC 9989, 4.7). A public ending above it is not the company.
    if RANK[below] < RANK[policy] and (not own or psd == "n" or not (above := parent_dmarc(dns, domain)) or is_public(*above)):
        weak.append(f"앞에 이름이 더 붙은 주소(예: news.{domain})는 더 약하게 다룹니다({below}). sp 와 np 를 지우면 p 와 같아집니다.")
    if not own and is_public(source, tags):
        weak.append(f"우리 설정이 아니라 {source} 전체의 설정입니다. _dmarc.{domain} 에 직접 넣으세요.")
    text = " ".join(weak) or f"확인되지 않은 메일은 {'거절하라' if policy == 'reject' else '스팸함으로 보내라'}고 적혀 있습니다({tag}={policy})."
    text += "" if own else f" 상위 도메인 {source} 의 설정이 적용됩니다."
    hint = "" if re.search(r"mailto:[^\s@,]+@[^\s@,]", tags.get("rua", ""), re.I) else " 참고: 보고서를 받을 주소(rua=mailto:)가 없어 누가 우리 이름을 쓰는지 알 수 없습니다."
    return WEAK if weak else OK, text + hint


def judge_dkim(dns: Dns, domain: str, selector: str) -> tuple[str, str]:
    records = [text for text in dns.txt(f"{selector}._domainkey.{domain}")[1] if re.search(r"(?:^|;)\s*p\s*=", text)]
    if len(records) != 1:
        return BAD, f"{selector} 라는 열쇠가 {len(records)}개입니다. 꼭 하나여야 합니다. 이름과 값을 메일 회사의 안내와 비교해 고치세요."
    tags = read_tags(records[0])
    if tags.get("v", "DKIM1") != "DKIM1" or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", re.sub(r"[ \t\r\n]", "", tags["p"])):
        return BAD, "열쇠가 취소됐거나(p= 뒤가 비어 있음) 잘못 적혀 있습니다. 메일 회사가 안내한 값을 그대로 다시 넣으세요."
    if "y" in re.split(r"\s*:\s*", tags.get("t", "")):
        return WEAK, "시험 상태(t=y)라 받는 쪽이 서명을 없는 것처럼 다룹니다. 시험이 끝났으면 t=y 를 지우세요."
    return OK, "열쇠가 있습니다. 서명이 실제로 붙는지는 Gmail로 시험 메일을 보내 '원본 보기'에서 확인하세요."


def read_domain(text: str) -> str:
    """The name as the DNS knows it: Korean letters become xn--... Raises ValueError with a hint."""
    if "@" in text:
        raise ValueError(f"{show(text)}: 메일 주소가 아니라 @ 뒤의 도메인만 적으세요. 예) shop.example.com")
    if "/" in text or ":" in text:
        raise ValueError(f"{show(text)}: https:// 와 뒤의 / 를 빼고 도메인만 적으세요. 예) shop.example.com")
    try:
        name = text.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        name = ""
    if "_" in name or not is_name(name):
        raise ValueError(f"{show(text)}: 도메인 이름의 형식이 아닙니다. 예) shop.example.com")
    return name


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(
        description="다른 사람이 우리 회사 주소로 메일을 보낼 수 있는지, 공개된 설정(SPF, DMARC)으로 확인합니다.",
        epilog="도메인 이름을 Google의 공개 조회 서비스(dns.google)에, 답이 없으면 Cloudflare(cloudflare-dns.com)에 보냅니다. "
               "상위 도메인과 SPF 줄에 적힌 이름도 함께 찾습니다. 다른 내용은 보내지 않습니다.")
    ap.add_argument("domains", nargs="+", metavar="도메인", help=f"메일 주소에서 @ 뒤의 이름. {MAX_DOMAINS}개까지 적을 수 있습니다.")
    ap.add_argument("--selector", metavar="이름", help="DKIM 열쇠의 이름(selector). 메일 회사의 DKIM 화면에 나옵니다.")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("확인할 도메인을 적으세요. 예) python mail_domain_check.py shop.example.com", file=sys.stderr)
        raise
    selector = args.selector and args.selector.lower()
    try:
        domains = {read_domain(text): text for text in args.domains}
        if len(domains) > MAX_DOMAINS:
            raise ValueError(f"한 번에 {MAX_DOMAINS}개까지 확인합니다. 나누어 실행하세요.")
        if selector is not None and not NAME.fullmatch(selector):
            raise ValueError("--selector 에는 열쇠의 이름만 적으세요. 예) --selector google")
    except ValueError as exc:
        print(f"확인하지 못했습니다. {exc}", file=sys.stderr)
        return 2

    print("SPF: 우리 이름으로 메일을 보내도 되는 서버를 적은 목록입니다.\nDMARC: 확인되지 않은 메일을 받은 쪽이 어떻게 할지 정한 설정입니다.")
    print("DKIM: 나가는 메일에 붙이는 서명입니다." + ("" if selector else " 열쇠의 이름(--selector)을 모르면 밖에서 볼 수 없어 확인하지 않았습니다."))
    dns, levels = Dns(), []
    for domain, text in domains.items():
        name, checks = domain if text.isascii() else f"{show(text)}({domain})", {" SPF": judge_spf, " DMARC": judge_dmarc}
        if selector:
            checks[" DKIM"] = lambda dns, domain: judge_dkim(dns, domain, selector)
        try:
            if not dns.txt(domain)[0]:
                raise Finding(UNKNOWN, "인터넷에 없는 이름입니다(NXDOMAIN). 철자를 확인하세요. 맞으면 도메인 등록이 끝났는지 바로 확인하세요.")
        except Finding as exc:
            checks = {"": lambda *_, result=exc.args: result}  # nothing else can be found out
        for label, check in checks.items():
            try:
                level, explanation = check(dns, domain)
            except Finding as exc:
                level, explanation = exc.args
            levels.append(level)
            print(f"[{level}] {name}{label}: {explanation}", flush=True)
    print(f"모두 {len(levels)}개 확인: " + ", ".join(f"{level} {levels.count(level)}" for level in (OK, BAD, WEAK, UNKNOWN)))
    print("한 글자 다른 주소, 문자, 전화, 이미 뚫린 메일함에서 나가는 메일은 이 설정으로 막지 못합니다.")
    if levels.count(OK) == len(levels):
        return 0
    print("통과가 아닙니다. '확인 못함'도 통과가 아닙니다. 메일 회사나 홈페이지 업체에 이 결과를 보내 부탁해도 됩니다.\n"
          "순서: templates/sme-ops/STAFF_AND_SAAS.md 의 \"우리 주소로 가짜 메일을 보내지 못하게 하는 설정\"\n"
          "메일을 전혀 보내지 않는 도메인에만 이 두 줄을 TXT로 넣으세요. 메일을 보내는 도메인에 넣으면 우리 메일이 사라집니다.\n"
          "  도메인 이름 그대로: v=spf1 -all\n  앞에 _dmarc. 를 붙인 이름: v=DMARC1; p=reject")
    return 1


if __name__ == "__main__":
    sys.exit(main())
