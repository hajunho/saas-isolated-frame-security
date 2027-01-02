"""Unit tests for mail_domain_check.py. They only talk to a web server on 127.0.0.1."""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import mail_domain_check
from mail_domain_check import BAD, OK, UNKNOWN, WEAK, Dns, Finding, judge_dkim, judge_dmarc, judge_spf, read_domain

HERE = pathlib.Path(__file__).resolve().parent
SHOP = "shop.example.com"
REPORTS = "; rua=mailto:dmarc@shop.example.com"
Zone = dict[str, "list[str] | int"]  # the TXT records of a name, or the error code of the DNS


def rcode(zone: Zone, name: str) -> tuple[int, list[str]]:
    found = zone.get(name, 3)
    return (found, []) if isinstance(found, int) else (0, found)


class FakeDns(Dns):
    """Without HTTP, for the rules."""

    def __init__(self, zone: Zone) -> None:
        with mock.patch("urllib.request.build_opener"):  # slow
            super().__init__()
        self.zone, self.asked = zone, []

    def _ask(self, _address: str, _quoted: bool, name: str) -> tuple[int, list[str]]:
        self.asked.append(name)
        return rcode(self.zone, name)


def judge(check, zone: Zone, *more: str, domain: str = SHOP) -> tuple[str, str]:
    try:
        return check(FakeDns(zone), domain, *more)
    except Finding as exc:
        return exc.args


class TestSpf(unittest.TestCase):
    def level(self, *records: str, **others: "list[str] | int") -> tuple[str, str]:
        zone: Zone = {SHOP: list(records)}
        return judge(judge_spf, zone | {f"{name}.example.net": value for name, value in others.items()})

    def test_how_the_line_ends(self) -> None:
        for record, expected in (
            ("v=spf1 ip4:192.0.2.1 -all", OK), ("v=spf1 ip4:192.0.2.0/24 ~all", OK), ("V=SPF1 IP4:192.0.2.1 -ALL", OK),
            ("v=spf1 -all", OK), ("v=spf1  a   -all ", OK), ("v=spf1 -all redirect=gone.example.net", OK),
            ("v=spf1 a ?all", WEAK), ("v=spf1 a", WEAK), ("v=spf1", WEAK),
            ("v=spf1 +all", BAD), ("v=spf1 a all", BAD), ("v=spf1 ip4:0.0.0.0/0 -all", BAD), ("v=spf1 a/0 -all", BAD),
            ("v=spf1 ip6:::/0 -all", BAD), ("v=spf1 -ip4:0.0.0.0/0 ~all", OK), ("v=spf1 ip4:192.0.2.0/8 ~all", OK),
            # Two halves are everybody as well; a and mx have one length for each kind of address
            ("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all", BAD), ("v=spf1 ip4:192.0.2.0/7 -all", BAD), ("v=spf1 ip6:2000::/3 -all", BAD),
            ("v=spf1 ip6:2001:db8::/16 -all", OK), ("v=spf1 ip6:2001:db8::/15 -all", BAD), ("v=spf1 a/0//64 -all", BAD), ("v=spf1 mx/24//0 -all", BAD),
            ("v=spf1 a:mail.example.net//0 -all", BAD), ("v=spf1 ?ip4:0.0.0.0/0 -all", WEAK), ("v=spf1 ?ip4:0.0.0.0/0 +all", BAD),
        ):
            self.assertEqual(self.level(record)[0], expected, record)
        self.assertIn("모든 서버", self.level("v=spf1 +all")[1])
        self.assertIn("거절해도 된다", self.level("v=spf1 -all")[1])
        self.assertIn("의심하라", self.level("v=spf1 ~all")[1])

    def test_no_line_or_more_than_one(self) -> None:
        for records in ((), ("google-site-verification=abc",), ("v=spf10 -all",), ('"v=spf1 -all"',), (" v=spf1 -all",), ("spf2.0/pra -all",)):
            level, text = self.level(*records)
            self.assertEqual(level, BAD, records)
            self.assertIn("SPF가 없거나", text)
        level, text = self.level("v=spf1 a -all", "v=spf1 mx -all")
        self.assertEqual(level, BAD)
        self.assertIn("2개라 모두 무시됩니다. 하나로 합치세요", text)
        self.assertEqual(self.level("MS=ms1", "v=spf1 -all", "v=verification spf1")[0], OK)

    def test_a_mistake_makes_the_whole_line_invalid(self) -> None:
        for term in ("include:", "include: _spf.example.net", "ipv4:192.0.2.1", "ip4:192.0.2", "ip4:192.0.2.256", "ip4:", "ip6:xyz", "a:", "all:x",
                     "a/x", "192.0.2.1", "--all", "redirect=", "all/24", "all:mail.example.net", "allow", "a:192.0.2.1", "include:192.0.2.1", "mx:mail", "exists", "ptr:",
                     "ip4", "ip4/24", "ip4:192.0.2.0/33", "ip4:192.0.2.0/024", "ip4:192.0.2.0/255.255.255.0", "ip4:192.0.2.0//24", "ip4:192.0.2.01",
                     "ip6:1:2", "ip6:192.0.2.1", "ip4:2001:db8::1", "ip6:2001:db8::/129", "ip6:fe80::1%1", "a/33", "mx//129", "a:mail.example.net/",
                     "include:a.example.net/24", "include:a.example.net//64", "ptr:example.net/24", "include:%{i.example.net", "include:%{x}.example.net", "exists:%i.example.net",
                     "exp=", "exp=a.example.net exp=a.example.net", "redirect=192.0.2.1", "\u00a0a", "include:a..example.net", "include:http://example.net", "\u2013all"):
            level, text = self.level(f"v=spf1 {term} -all")
            self.assertEqual(level, BAD, term)
            self.assertRegex(text, "잘못")
        # Also when it stands behind "all", and when redirect is there twice
        self.assertEqual(self.level("v=spf1 -all ipv4:192.0.2.1")[0], BAD)
        self.assertEqual(self.level("v=spf1 redirect=a.example.net redirect=a.example.net", a=["v=spf1 -all"])[0], BAD)
        for term in ("a:mail.example.net/24//64", "mx//64", "ptr", "ptr:example.net", "exists:%{i}.example.net", "ip6:2001:db8::/32",
                     "ip4:192.0.2.255/32", "exp=why.example.net", "ip6:::1/128", "ip6:::ffff:192.0.2.1", "a:MAIL.example.net./32//128", "a:%{d}", "exists:%{IR}.%{l1r+-}._spf.%{d2}", "a:x.xn--3e0b707e", "unknown=setting", "x-y=", "?a", "+mx"):
            self.assertEqual(self.level(f"v=spf1 {term} -all")[0], OK, term)

    def test_redirect_takes_the_ending_of_the_other_line(self) -> None:
        for ending, expected in (("-all", OK), ("~all", OK), ("?all", WEAK), ("", WEAK), ("+all", BAD)):
            self.assertEqual(self.level("v=spf1 REDIRECT=Other.example.net.", other=[f"v=spf1 a {ending}"])[0], expected, ending)
        self.assertEqual(self.level("v=spf1 ?ip4:0.0.0.0/0 redirect=other.example.net", other=["v=spf1 +all"])[0], BAD)
        self.assertEqual(self.level("v=spf1 redirect=other.example.net")[0], BAD)
        self.assertEqual(self.level("v=spf1 redirect=other.example.net", other=2)[0], UNKNOWN)
        self.assertEqual(self.level("v=spf1 redirect=%{d}.example.net")[0], UNKNOWN)

    def test_includes(self) -> None:
        line = "v=spf1 include:other.example.net ~all"
        for other in (["v=spf1 a -all"], ["v=spf1 a ?all"], ["something else", "v=spf1 a ~all"]):
            self.assertEqual(self.level(line, other=other)[0], OK, other)
        for other in (3, [], ["something else"], ["v=spf1 -all", "v=spf1 -all"], ["v=spf1 ipv4:192.0.2.1"]):
            self.assertEqual(self.level(line, other=other)[0], BAD, other)
        self.assertIn("other.example.net", self.level(line)[1])
        for other, mistake in ((["v=spf1 ipv4:192.0.2.1"], "other.example.net 에 잘못"), (["v=spf1 -all", "v=spf1 -all"], "other.example.net 에 SPF 줄이 2개")):
            text = self.level(line, other=other)[1]
            self.assertIn(mistake, text)
            self.assertIn("그 회사에 알리세요", text)  # nobody can repair somebody else's line
        self.assertIn("ip4: 를", self.level("v=spf1 a:192.0.2.1 -all")[1])
        # The message names the line with the hole, not the own one
        text = self.level(line, other=["v=spf1 include:third.example.net -all"], third=["v=spf1 ip4:0.0.0.0/0 -all"])[1]
        self.assertIn("불러오는 third.example.net 때문에", text)
        self.assertNotIn("불러오는", self.level("v=spf1 include:other.example.net +all", other=["v=spf1 -all"])[1])
        self.assertEqual(self.level("v=spf1 ?include:other.example.net -all", other=["v=spf1 +all"])[0], WEAK)
        self.assertEqual(self.level("v=spf1 ?include:other.example.net redirect=third.example.net", other=["v=spf1 +all"], third=["v=spf1 -all"])[0], WEAK)
        # Everybody may send, two includes deep
        self.assertEqual(self.level(line, other=["v=spf1 include:third.example.net -all"], third=["v=spf1 +all"])[0], BAD)
        self.assertEqual(self.level("v=spf1 -include:other.example.net ~all", other=["v=spf1 +all"])[0], OK)
        # No answer is not "missing", and it does not hide a clear mistake
        self.assertEqual(self.level(line, other=2)[0], UNKNOWN)
        self.assertEqual(self.level("v=spf1 include:other.example.net +all", other=2)[0], BAD)
        self.assertEqual(self.level("v=spf1 include:other.example.net include:gone.example.net ~all", other=2)[0], BAD)

    def test_more_than_ten_lookups(self) -> None:
        ten = "v=spf1 include:other.example.net a mx ptr exists:%{i}.example.net redirect=last.example.net"
        others = {"other": ["v=spf1 a:x.example.net mx ip4:192.0.2.1 ip6:2001:db8::1 exp=x.example.net -all a a a a"], "last": ["v=spf1 a a ~all"]}
        level, text = self.level(ten, **others)
        self.assertEqual(level, OK, text)
        self.assertIn("적어도 10번(한도 10번)", text)
        level, text = self.level(ten.replace(" mx ", " mx mx "), **others)
        self.assertEqual(level, BAD)
        self.assertIn("11번", text)
        level, text = self.level("v=spf1 " + "ip4:192.0.2.1 " * 40 + "-all")
        self.assertEqual(level, OK)
        self.assertIn(" 0번(한도", text)
        self.assertNotIn("매크로", text)

    def test_loops_end(self) -> None:
        for record in (f"v=spf1 include:{SHOP} -all", f"v=spf1 redirect={SHOP}", "v=spf1 " + f"include:{SHOP} " * 40 + "-all"):
            level, text = self.level(record)
            self.assertEqual(level, BAD)
            self.assertIn("30번이 넘습니다", text)
        self.assertEqual(self.level("v=spf1 include:other.example.net -all", other=[f"v=spf1 include:{SHOP} -all"])[0], BAD)
        dns = FakeDns({SHOP: [f"v=spf1 include:{SHOP} -all"]})
        judge_spf(dns, SHOP)
        self.assertEqual(dns.asked, [SHOP])  # every name is asked for once

    def test_macros_are_counted_and_not_followed(self) -> None:
        dns = FakeDns({SHOP: ["v=spf1 include:%{i}._spf.example.net exists:%{i}.example.net ~all"]})
        level, text = judge_spf(dns, SHOP)
        self.assertEqual((level, dns.asked), (OK, [SHOP]))
        self.assertIn("매크로", text)
        self.assertIn("2번(한도", text)
        self.assertEqual(self.level("v=spf1 " + "include:%{i}.example.net " * 11 + "~all")[0], BAD)

    def test_exists_without_the_address_of_the_server(self) -> None:
        # Such a name exists for every sender or for none
        for name in ("always.example.net", "%{d}.example.net", "%{l}.example.net"):
            level, text = self.level(f"v=spf1 exists:{name} -all")
            self.assertEqual(level, UNKNOWN, name)
            self.assertIn(name, text)
        for term in ("-exists:always.example.net", "exists:%{ir}.example.net", "exists:%{P}.example.net"):
            self.assertEqual(self.level(f"v=spf1 {term} -all")[0], OK, term)

    def test_a_name_with_www_gets_a_hint(self) -> None:
        self.assertIn("www. 를 빼고", judge(judge_spf, {}, domain="www.example.com")[1])
        self.assertNotIn("www.", judge(judge_spf, {}, domain="shop.example.com")[1])

    def test_text_from_records_is_cleaned(self) -> None:
        for record in ("v=spf1 \x1b[2J\u202e\x07 -all", "v=spf1 include:\x1b]0;x\x07 -all"):
            level, text = self.level(record)
            self.assertEqual(level, BAD)
            self.assertTrue(text.isprintable(), ascii(text))
        self.assertIn("x" * 100 + "... .", self.level("v=spf1 " + "x" * 5000)[1])
        self.assertIn(" " + "x" * 100 + " .", self.level("v=spf1 " + "x" * 100)[1])


class TestDmarc(unittest.TestCase):
    def level(self, *records: str, domain: str = SHOP, **parents: "list[str] | int") -> tuple[str, str]:
        zone: Zone = {f"_dmarc.{domain}": list(records)} if records else {}
        return judge(judge_dmarc, zone | {f"_dmarc.{name.replace('_', '.')}": value for name, value in parents.items()}, domain=domain)

    def test_policies(self) -> None:
        for record, expected in (
            ("v=DMARC1; p=reject", OK), ("v=DMARC1;p=quarantine;", OK), ("v = DMARC1 ; P = Reject", OK), ("v=DMARC1; p=reject; x=unknown", OK),
            ("v=DMARC1; p=none", WEAK), ("v=DMARC1; p=NONE; t=y", WEAK),
            ("v=DMARC1; p=reject; t=y", WEAK), ("v=DMARC1; p=quarantine; t=Y", WEAK), ("v=DMARC1; p=reject; t=n", OK),
            ("v=DMARC1; p=reject; pct=50", WEAK), ("v=DMARC1; p=reject; pct=0", WEAK), ("v=DMARC1; p=reject; pct=100", OK),
            ("v=DMARC1; p=reject; sp=none", WEAK), ("v=DMARC1; p=reject; sp=quarantine", WEAK), ("v=DMARC1; p=quarantine; sp=reject", OK),
            ("v=DMARC1; p=reject; np=none", WEAK), ("v=DMARC1; p=reject; sp=reject; np=reject", OK),
        ):
            self.assertEqual(self.level(record + REPORTS)[0], expected, record)
        self.assertIn("아무것도 막지 않습니다", self.level("v=DMARC1; p=none")[1])
        for policy, word in (("reject", "거절하라"), ("quarantine", "스팸함으로 보내라")):
            text = self.level(f"v=DMARC1; p={policy}; psd=y")[1]
            self.assertIn(word, text)
            self.assertNotIn("전체의 설정", text)
            self.assertNotIn("상위 도메인", text)

    def test_missing_invalid_or_double(self) -> None:
        for records in (
            (), ("v=spf1 -all",), ("v=dmarc1; p=reject",), ("v=DMARC1 p=reject",), ("p=reject; v=DMARC1",), ("v=DMARC10; p=reject",),
            ('"v=DMARC1; p=reject"',), ("v=DMARC1",), ("v=DMARC1; p=",), ("v=DMARC1; p=block",), ("v=DMARC1; p=reject rua=mailto:a@example.com",),
            ("v=DMARC1; sp=reject",), ("v=DMARC1; p=reject; sp=all",), ("v=DMARC1; p=reject; np=x",), ("v=DMARC1; p=none; p=reject",),
            ("v=DMARC1; p=reject", "v=DMARC1; p=reject"),
            ("v=DMARC1; p=reject\u00a0",), ("v=DMARC1; \u00a0p=reject",),  # a blank copied from a web page is part of the value
        ):
            self.assertEqual(self.level(*records)[0], BAD, records)
        self.assertIn("DMARC가 없거나", self.level()[1])
        self.assertIn("p 값이", self.level("v=DMARC1; sp=reject")[1])
        self.assertEqual(self.level("another record", "v=DMARC1; p=reject")[0], OK)

    def test_an_address_for_reports_is_only_a_hint(self) -> None:
        level, text = self.level("v=DMARC1; p=reject")
        self.assertEqual(level, OK)
        self.assertIn("참고", text)
        self.assertIn("참고", self.level("v=DMARC1; p=reject; rua=mailto:")[1])
        self.assertIn("참고", self.level("v=DMARC1; p=reject; rua=a@example.com")[1])
        self.assertNotIn("참고", self.level("v=DMARC1; p=reject; rua=MAILTO:a@example.com")[1])

    def test_the_policy_of_a_parent_domain(self) -> None:
        for record, expected in (("p=reject", OK), ("p=reject; sp=none", WEAK), ("p=none; sp=reject", OK), ("p=reject; np=none", WEAK), ("p=none", WEAK), ("p=reject; t=y", WEAK)):
            level, text = self.level(example_com=["v=DMARC1; " + record + REPORTS])
            self.assertEqual(level, expected, record)
            self.assertIn("상위 도메인 example.com", text)
        # The own record counts first; then the highest one, and psd=n ends the search
        strict, open_ = ["v=DMARC1; p=reject"], ["v=DMARC1; p=none"]
        self.assertEqual(self.level(*strict, example_com=open_)[0], OK)
        self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=open_, example_com=strict)[0], OK)
        self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=["v=DMARC1; p=none; psd=n"], example_com=strict)[0], WEAK)
        self.assertEqual(self.level(example_com=strict * 2)[0], BAD)
        # A public ending (psd=y) is not the company, and it only speaks for it when nobody else does
        level, text = self.level(com=["v=DMARC1; p=reject; psd=y"])
        self.assertEqual(level, WEAK)
        self.assertIn("com 전체의 설정", text)
        self.assertEqual(self.level(com=["v=DMARC1; p=none; psd=y"], example_com=strict)[0], OK)
        # Directly below a public ending stands the company; a line further down does not speak for it
        ending = ["v=DMARC1; p=none; psd=y"]
        self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=strict, com=ending)[0], WEAK)
        self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=strict, example_com=ending)[0], OK)

    def test_an_unusable_record_above_is_skipped(self) -> None:
        strict = ["v=DMARC1; p=reject"]
        for broken in (strict * 2, ["v=DMARC1; p=none; p=reject"]):
            level, text = self.level(domain="a.shop.example.com", shop_example_com=broken)
            self.assertEqual(level, BAD)
            self.assertIn("_dmarc.shop.example.com 에", text)
            self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=broken, example_com=strict)[0], OK)
            self.assertEqual(self.level(*strict, example_com=broken)[0], OK)

    def test_sp_only_counts_in_the_top_record(self) -> None:
        record = "v=DMARC1; p=reject; sp=none"
        self.assertEqual(self.level(record)[0], WEAK)
        self.assertEqual(self.level(record, example_com=["v=DMARC1; p=reject"])[0], OK)
        self.assertEqual(self.level(record + "; psd=n", example_com=["v=DMARC1; p=reject"])[0], WEAK)
        # A public ending above is not the company, so this is still its top record
        self.assertEqual(self.level(record, example_com=["v=DMARC1; p=reject; psd=y"])[0], WEAK)
        self.assertEqual(self.level(record, com=["v=DMARC1; p=reject"])[0], WEAK)

    def test_at_most_eight_names_are_asked_for(self) -> None:
        dns = FakeDns({})
        self.assertEqual(judge_dmarc(dns, "a.b.c.d.e.f.g.h.i.j.mail.example.com")[0], BAD)
        self.assertEqual(dns.asked[:3], ["_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com", "_dmarc.g.h.i.j.mail.example.com", "_dmarc.h.i.j.mail.example.com"])
        self.assertEqual((len(dns.asked), dns.asked[-1]), (8, "_dmarc.com"))

    def test_an_error_is_never_missing(self) -> None:
        self.assertEqual(judge(judge_dmarc, {f"_dmarc.{SHOP}": 2})[0], UNKNOWN)
        level, text = self.level(example_com=2)
        self.assertEqual(level, UNKNOWN)
        self.assertIn("SERVFAIL", text)
        self.assertEqual(self.level(example_com=5)[0], UNKNOWN)
        self.assertEqual(self.level(domain="a.shop.example.com", shop_example_com=["v=DMARC1; p=reject"], example_com=2)[0], UNKNOWN)


class TestDkim(unittest.TestCase):
    def test_keys(self) -> None:
        for records, expected in (
            (["v=DKIM1; k=rsa; p=MIGfMA0G"], OK), (["p=MIGf MA0G"], OK), (["k=rsa; p=QUJD; t=s"], OK), (["v=spf1 -all", "p=QUJD"], OK),
            (["v=DKIM1; p="], BAD), (["v=DKIM1; p=QUJD\\"], BAD), (["v=DKIM2; p=QUJD"], BAD), (["p=QUJD", "p=QUJD"], BAD),
            ([], BAD), (3, BAD), (["v=DKIM1; k=rsa"], BAD), (["p=QUJD; p=QUJD"], BAD), (["p=QUJD; t=s:y"], WEAK), (2, UNKNOWN),
        ):
            self.assertEqual(judge(judge_dkim, {f"key1._domainkey.{SHOP}": records}, "key1")[0], expected, records)


class Resolver(http.server.BaseHTTPRequestHandler):
    """Both services: /google sends the bare text, /cloudflare puts every string in quotes."""
    zone: Zone = {}
    faults: dict[str, object] = {}  # service -> status, body or "silent"
    seen: list[tuple[str, str, dict[str, str]]] = []
    done = threading.Event()

    def do_GET(self) -> None:
        service, query = self.path[1:].partition("?")[0], parse_qs(urlsplit(self.path).query)
        name = query.get("name", [""])[0]
        self.seen.append((service, name, {key.lower(): value for key, value in self.headers.items()}))
        status, texts = rcode(self.zone, name)
        rows = [text if service == "google" else text if text.startswith('"') else json.dumps(text) for text in texts]
        alias = {"name": name, "type": 5, "data": "alias.example.net."}
        answer = {"Status": status, "TC": False, "Question": [{"name": name.upper() + ".", "type": 16}],
                  "Answer": [alias] + [{"name": name, "type": 16, "TTL": 1, "data": row} for row in rows]}
        fault = self.faults.get(service)
        if fault == "silent":
            self.done.wait(5)
            return
        if isinstance(fault, dict):
            answer |= fault
        body = fault if isinstance(fault, bytes) else json.dumps({key: value for key, value in answer.items() if value is not None}).encode()
        self.send_response(fault if isinstance(fault, int) else 200)
        if fault == 302:
            self.send_header("Location", "/elsewhere?name=x")
        self.end_headers()
        with contextlib.suppress(OSError):  # the visitor leaves
            for _ in range(40 if fault == "drip" else 0):  # a good answer, never silent for long, but slow
                self.wfile.write(b" ")
                self.done.wait(0.05)
            self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class WithResolver(unittest.TestCase):
    GOOD: Zone = {SHOP: ["v=spf1 mx -all"], f"_dmarc.{SHOP}": ["v=DMARC1; p=reject" + REPORTS]}

    @classmethod
    def setUpClass(cls) -> None:
        Resolver.done.clear()  # the class before this one has set it
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Resolver)
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05})
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        Resolver.done.set()
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self) -> None:
        Resolver.zone, Resolver.faults = dict(self.GOOD), {}
        Resolver.seen.clear()
        for patch in (mock.patch.object(mail_domain_check, "RESOLVERS", [(self.base + "/google", False), (self.base + "/cloudflare", True)]),
                      mock.patch.dict(os.environ, {"no_proxy": "*"})):
            patch.start()
            self.addCleanup(patch.stop)

    def run_main(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                code = mail_domain_check.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue()


class TestServices(WithResolver):
    def test_only_the_name_is_sent(self) -> None:
        self.assertEqual(Dns().txt(SHOP), (True, ["v=spf1 mx -all"]))
        ((service, name, headers),) = Resolver.seen  # the second service is not asked
        self.assertEqual((service, name, headers["accept"]), ("google", SHOP, "application/dns-json"))
        self.assertEqual(headers.keys(), {"accept", "user-agent", "connection", "host", "accept-encoding"})

    def test_the_second_service_helps_when_the_first_one_fails(self) -> None:
        for fault in (500, 302, b"", b"<html>login</html>", b"[]", b"null", b"[" * 100_000, b"\xff", {"Status": None}, {"Status": "0"}, {"TC": True},
                      {"Status": 2}, {"Question": []}, {"Question": [{"name": "other.example.com."}]}, {"Answer": 7}, {"Answer": [{"type": 16}]},
                      {"Answer": [{"type": 16, "data": 7}]}, {"Comment": "x" * mail_domain_check.MAX_ANSWER}):
            Resolver.faults = {"google": fault}
            self.assertEqual(Dns().txt(SHOP), (True, ["v=spf1 mx -all"]), str(fault)[:80])
            self.assertEqual(Resolver.seen[-1][0], "cloudflare", str(fault)[:80])
        self.assertNotIn("elsewhere", {service for service, _, _ in Resolver.seen})

    def test_both_services_fail(self) -> None:
        for fault, word in ((500, "인터넷 연결"), (b"<html>", "인터넷 연결"), ({"Status": "\x1b[2J"}, "인터넷 연결"), ({"Status": 2}, "SERVFAIL")):
            Resolver.faults = {"google": fault, "cloudflare": fault}
            with self.assertRaises(Finding) as caught:
                Dns().txt(SHOP)
            self.assertEqual(caught.exception.args[0], UNKNOWN)
            self.assertIn(word, caught.exception.args[1])
        with socket.socket() as nobody:
            nobody.bind(("127.0.0.1", 0))  # nobody listens here
            closed = f"http://127.0.0.1:{nobody.getsockname()[1]}/"
            with mock.patch.object(mail_domain_check, "RESOLVERS", [(closed, False), (closed + "2", True)]), mock.patch.object(mail_domain_check, "SECONDS", 0.5):
                code, output = self.run_main(SHOP)
        self.assertEqual(code, 1)
        self.assertIn("확인 못함 1", output)

    def test_a_silent_service_is_asked_last_from_then_on(self) -> None:
        Resolver.faults = {"google": "silent"}
        with mock.patch.object(mail_domain_check, "SECONDS", 0.3):
            dns = Dns()
            self.assertTrue(dns.txt(SHOP)[0])
            self.assertTrue(dns.txt(f"_dmarc.{SHOP}")[0])
        self.assertEqual([service for service, _, _ in Resolver.seen], ["google", "cloudflare", "cloudflare"])

    def test_a_dripping_service_is_left(self) -> None:
        Resolver.faults = {"google": "drip"}
        with mock.patch.object(mail_domain_check, "SECONDS", 0.3):
            self.assertTrue(Dns().txt(SHOP)[0])
        self.assertEqual([service for service, _, _ in Resolver.seen], ["google", "cloudflare"])

    def test_split_and_quoted_text(self) -> None:
        # Two pieces belong together without a space; \" and \046 are a quote and a point
        Resolver.faults = {"google": 500}
        Resolver.zone = {SHOP: ['"v=spf1 include:_spf.exam" "ple.net \\045all \\"x\\""', "plain"]}
        self.assertEqual(Dns().txt(SHOP), (True, ['v=spf1 include:_spf.example.net -all "x"', "plain"]))
        # Somebody typed the quotes into the DNS: the first service cannot show it clearly, the second one does
        Resolver.faults, Resolver.zone = {}, {SHOP: ['"\\"v=spf1 -all\\""']}
        self.assertEqual(Dns().txt(SHOP), (True, ['"v=spf1 -all"']))

    def test_no_such_name_and_no_such_setting_are_different(self) -> None:
        Resolver.zone = {SHOP: []}
        self.assertEqual(Dns().txt(SHOP), (True, []))
        self.assertEqual(Dns().txt("gone.example.com"), (False, []))


class TestMain(WithResolver):
    def test_exit_codes(self) -> None:
        code, output = self.run_main(SHOP)
        self.assertEqual(code, 0, output)
        self.assertIn(f"[{OK}] {SHOP} SPF", output)
        self.assertIn(f"[{OK}] {SHOP} DMARC", output)
        self.assertIn("밖에서 볼 수 없어", output)
        self.assertNotIn("v=spf1 -all", output)
        code, output = self.run_main(SHOP, "SHOP.example.com.", "gone.example.com")
        self.assertEqual(code, 1)
        self.assertIn("gone.example.com: 인터넷에 없는 이름입니다(NXDOMAIN)", output)
        self.assertIn("모두 3개 확인: 통과 2, 위험 0, 주의 0, 확인 못함 1", output)
        Resolver.zone[f"_dmarc.{SHOP}"] = ["v=DMARC1; p=none" + REPORTS]
        code, output = self.run_main(SHOP)
        self.assertEqual(code, 1)
        for line in ("v=spf1 -all", "v=DMARC1; p=reject"):  # the advice for a domain without mail
            self.assertIn(line, output)

    def test_dkim_with_the_name_of_the_key(self) -> None:
        Resolver.zone[f"key1._domainkey.{SHOP}"] = ["v=DKIM1; p=QUJD"]
        code, output = self.run_main(SHOP, "--selector", "KEY1")
        self.assertEqual(code, 0, output)
        self.assertIn(f"[{OK}] {SHOP} DKIM", output)
        self.assertEqual(self.run_main(SHOP, "--selector", "key2")[0], 1)
        for wrong in ("", "a b", "a@b", "a..b", "x&type=A"):
            self.assertEqual(self.run_main(SHOP, "--selector", wrong)[0], 2, wrong)

    def test_wrong_names_are_refused_before_anything_is_sent(self) -> None:
        for name, hint in (
            ("https://shop.example.com", "https://"), ("shop.example.com/login", "https://"), ("shop.example.com:443", "https://"),
            ("help@shop.example.com", "@"), ("shop", "형식"), ("", "형식"), ("a..example.com", "형식"), (".example.com", "형식"), ("a b.example.com", "형식"),
            ("a-.example.com", "형식"), ("a_b.example.com", "형식"), ("192.0.2.1", "형식"), ("a" * 64 + ".com", "형식"), ("a.example.com\n", "형식"),
            ("a&b.example.com", "형식"), ("a." * 130 + "com", "형식"), ("\x1b[2J.example.com", "형식"),
        ):
            code, output = self.run_main(SHOP, name)
            self.assertEqual(code, 2, ascii(name))
            self.assertIn(hint, output)
            self.assertNotIn("\x1b", output)
        self.assertIn("@ 뒤의 도메인만", self.run_main("help@shop.example.com")[1])
        code, output = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("확인할 도메인을 적으세요", output)
        self.assertEqual(self.run_main(*(f"a{number}.example.com" for number in range(21)))[0], 2)
        self.assertEqual(Resolver.seen, [])
        with mock.patch.object(mail_domain_check, "MAX_DOMAINS", 2):
            self.assertEqual(self.run_main("gone1.example.com", "gone2.example.com")[0], 1)

    def test_korean_names(self) -> None:
        self.assertEqual(read_domain("가게.example.com"), "가게".encode("idna").decode() + ".example.com")
        self.assertEqual(read_domain("\u1100\u1161.kr"), read_domain("가.kr"))  # a Mac may take the letters apart
        ascii_name = read_domain("가게.한국")
        Resolver.zone = {ascii_name: ["v=spf1 -all"], f"_dmarc.{ascii_name}": ["v=DMARC1; p=reject"]}
        code, output = self.run_main("가게.한국")
        self.assertEqual(code, 0, output)
        self.assertIn(f"가게.한국({ascii_name})", output)

    def test_letters_that_the_console_does_not_know(self) -> None:
        out = io.TextIOWrapper(io.BytesIO(), encoding="cp949")
        with contextlib.redirect_stdout(out):
            self.assertEqual(mail_domain_check.main(["shop\u00e9.example.com"]), 1)
        out.flush()
        self.assertIn(b"shop?.example.com(xn--shop-", out.buffer.getvalue())

    def test_help_says_who_sees_the_name(self) -> None:
        code, output = self.run_main("--help")
        self.assertEqual(code, 0)
        for word in ("dns.google", "cloudflare-dns.com", "--selector"):
            self.assertIn(word, output)

    def test_korean_output_survives_an_old_windows_console(self) -> None:
        result = subprocess.run([sys.executable, "-S", "-W", "error", str(HERE / "mail_domain_check.py"), "caf\u00e9\u2713@example.com"],
                                capture_output=True, env={**os.environ, "PYTHONIOENCODING": "cp949", "PYTHONUTF8": "0"}, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
