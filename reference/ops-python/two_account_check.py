"""Tries on YOUR OWN test system whether one customer can open what belongs to another (Python 3.11+ stdlib).

What it checks: two test accounts, A and B. First A opens an address that belongs to A. Then B and a visitor
without a login open the same address and have to be refused. The same for addresses that only need a login,
and for steps that must not work before the second factor was passed. For pages that others may open, such as a
profile or a review, it checks that the answer does not carry the phone number or the address of A along.

WHY: somebody changed the number in the address and read the documents of other people. A transfer worked
although the second factor had been left out. After an update customers saw the data of others, for months in
one case. Every screen looked right to the people who tested with one account only. Another service sent the
phone number and the address of every member with the profile page. The screen did not show them.

    1. Make two ordinary customers on the test system and one order (or document) for each of them.
    2. Copy templates/sme-ops/two-accounts.example.json and write down their addresses.
    3. Put the logins into the environment, as the browser sends them (never into the file):
           TEST_LOGIN_A="Cookie: session=..."    TEST_LOGIN_B="Cookie: session=..."
           TEST_LOGIN_HALF="Cookie: session=..."   (only for steps: password passed, second factor not yet)
       "Authorization: Bearer ..." works as well. A and B need the same kind.
    4. python two_account_check.py two-accounts.json    (in CI after every release)

In shown_to_others, `path` is the page that others may open and shown_text is something of A that they may read
there, such as the nickname. hidden_texts are the phone number and the address of A. A has to see them at
own_path, because a mistyped number would never be found anywhere, and that would look like a pass.

It sends GET only, to one host only, one request after the other, follows no redirect and never shows a login
or the content of an answer. Do not list an address that changes something when it is opened, such as /logout.

Exit code: 0 = everybody was refused and nothing was sent along, 1 = something is open, unclear or could not be
checked, 2 = wrong settings.

Honest limit: it only tries the front page and the addresses you list, and only reading. Changing and deleting
(POST, PUT, DELETE) can have the same hole and have to be tested in your own code, see objectAccess.test.js. It
cannot tell whether a 200 with another content is a refusal: write the text of your refusal into denied_texts
(never a word of the menu), and a text that only the owner may see into own_text. In a single-page app every
address answers with the same empty frame: list the addresses of the API there. Two ordinary accounts do not
show what a wrong staff role can do. The texts are found without hyphens, with +82 and as JSON, HTML or link
codes. Write a phone number with its hyphens: then it is a warning as well when it is sent in three columns.
Texts in base64 or encrypted texts are not found.
"""
from __future__ import annotations

import argparse
import html
import os
import pathlib
import re
import sys
import time
from urllib.parse import unquote, urlsplit

from outside_check import DEFAULT_UA, OK, UNKNOWN, _entries, _is_text, _need, allowed_url
from page_script_check import DANGER, MAX_BYTES, WARNING, Answer, _json, _read, absolute, visit

MAX_ENTRIES = 100
PAUSE = 0.2  # seconds between two requests

WHO = {"a": "계정 A", "b": "계정 B", "half": "2단계 인증 전", "nobody": "로그인 없음"}
LOGINS = {"a": "TEST_LOGIN_A", "b": "TEST_LOGIN_B", "half": "TEST_LOGIN_HALF"}
GROUPS = {  # list in the settings: (who may open it, who must be refused)
    "belongs_to_a": ("a", ("b", "nobody")),
    "belongs_to_b": ("b", ("a", "nobody")),
    "login_only": ("a", ("nobody",)),
    "steps": ("a", ("half", "nobody")),
}
FIX = {
    "a": "주인인지 확인하지 않습니다. 조회, 수정, 내려받기가 모두 objectAccess.js 의 createObjectGate 를 거치게 하세요.",
    "half": "2단계 인증을 마쳤는지 서버가 확인하지 않습니다. 화면 순서에 맡기지 말고 이 주소에서도 확인하세요.",
    "nobody": "로그인했는지 확인하지 않습니다. 서버에서 먼저 로그인을 확인하고, 중간 저장소(캐시)에 개인 화면이 남지 않게 하세요.",
}
FIX["b"] = FIX["a"]
TEXT_RULE = "빈칸과 기호를 빼고 4자 이상이고, path 에는 없는 글자여야 합니다."
BETWEEN = r"[\s().+\\\u2010-\u2015-]+"  # what people put between the parts of a number


def _plain(text: str) -> str:
    """One spelling for all: .NET writes \\uC2DC, old scripts %uC2DC, some pages &#49884;, links %EC%8B%9C, and hyphens come and go."""
    text = re.sub(r"[\\%]u([0-9A-Fa-f]{4})", lambda match: chr(int(match[1], 16)), text)
    text = html.unescape(re.sub(r"&#\d{9,}", "", unquote(text)))  # unescape() gives up on a number of thousands of digits
    return re.sub(BETWEEN, "", text).casefold()


def _found(answer: Answer, texts: list[str], columns: bool = False) -> str:
    """Which of the texts are in the answer, in whatever spelling: "1, 3" or "". `columns`: also as "hp1": "010", "hp2": "0000"."""
    bodies = [_plain(answer.body.decode(charset, "replace")) for charset in ("utf-8", "cp949")]
    edge = r"(?<!\d(?=\d))"  # a column holds a whole number: 010, but not the 010 in 20270102
    numbers = []
    for number, text in enumerate(texts, 1):
        parts = [re.escape(_plain(part)) for part in re.split(BETWEEN, text) if part]
        if re.fullmatch(r"0[1-9]\d{7,9}", "".join(parts)):
            parts[0] = f"0?{parts[0][1:]}"  # 010-0000-1234 may be sent as +82 10-0000-1234
        patterns = ["".join(parts)]
        if columns:
            patterns.append(".{0,30}?".join(edge + part + edge for part in parts))
        if any(re.search(pattern, body) for pattern in patterns for body in bodies):
            numbers.append(str(number))
    return ", ".join(numbers)


def _usable(text: object, *paths: str) -> bool:
    """Long enough, and not a part of the address: many pages repeat their own address."""
    return _is_text(text) and len(_plain(text)) >= 4 and not any(_plain(text) in _plain(path) for path in paths)


def read_config(text: str) -> dict:
    config = _json(text)
    known = {"base", "login_page", "denied_texts", "half_login_page", "shown_to_others", *GROUPS}
    _need(config.keys() <= known, f"설정에는 {', '.join(sorted(known))} 만 쓸 수 있습니다.")
    base = config.get("base")
    _need(_is_text(base) and re.fullmatch(r"https?://[^/?#\\\s]+", base), "base 는 https://staging.example.com 처럼 적으세요.")
    try:
        host = urlsplit(base).hostname or ""
    except ValueError:
        raise ValueError("base 의 형식이 잘못됐습니다.") from None
    allowed_url(base, {host})
    base = base.lower()

    def full(path: object, name: str) -> str:
        """The path is put behind the host, so no path can lead to another host."""
        _need(_is_text(path) and path.startswith("/"), f"{name} 는 /orders/1001 처럼 / 로 시작해야 합니다.")
        return base + path

    groups = {key: _entries(config, key, MAX_ENTRIES, {"name", "path"}, {"own_text"}) for key in GROUPS}
    _need(groups["belongs_to_a"] and groups["belongs_to_b"], "belongs_to_a 와 belongs_to_b 에 주소를 하나 이상 적으세요.")
    for key, entries in groups.items():
        for number, entry in enumerate(entries, 1):
            place = f"{key} {number}번째"
            entry["url"] = full(entry["path"], f"{place}: path")
            _need("own_text" not in entry or _usable(entry["own_text"], entry["path"]), f"{place}: own_text 에는 주인만 볼 수 있는 글자를 적으세요. {TEXT_RULE}")
    shared = _entries(config, "shown_to_others", MAX_ENTRIES, {"name", "path", "shown_text", "own_path", "hidden_texts"}, set())
    for number, entry in enumerate(shared, 1):
        place, paths, texts = f"shown_to_others {number}번째", (entry["path"], entry["own_path"]), entry["hidden_texts"]
        entry["url"], entry["own_url"] = full(entry["path"], f"{place}: path"), full(entry["own_path"], f"{place}: own_path")
        _need(_usable(entry["shown_text"], *paths), f"{place}: shown_text 에는 남도 볼 수 있는 A의 글자(별명이나 후기)를 적으세요. {TEXT_RULE}")
        _need(isinstance(texts, list) and texts and all(_usable(text, *paths) for text in texts),
              f"{place}: hidden_texts 에는 남에게 보이면 안 되는 A의 전화번호나 집 주소를 목록으로 적으세요. {TEXT_RULE}")
    denied = config.get("denied_texts", [])
    _need(isinstance(denied, list) and all(map(_usable, denied)), "denied_texts 에는 거절할 때만 보이는 글의 목록을 적으세요. 각각 4자 이상이어야 합니다. 예: 조회 권한이 없습니다")
    login = config.get("login_page")
    if "login_page" in config and not (_is_text(login) and re.match(r"https://[^/?#\\\s]", login)):  # a login service may have its own host
        login = full(login, "login_page")
    _need(bool(groups["steps"]) == ("half_login_page" in config), "steps 와 half_login_page 는 함께 적어야 합니다.")
    return {
        "host": host, "front": f"{base}/", "groups": groups, "shared": shared, "denied": denied,
        "login": absolute(base, login) if login else None,
        "half": absolute(base, full(config["half_login_page"], "half_login_page")) if groups["steps"] else None,
    }


def read_logins(with_half: bool) -> dict[str, dict[str, str]]:
    """The login headers from the environment. An error never repeats the value."""
    logins: dict[str, dict[str, str]] = {"nobody": {}}
    for who, variable in LOGINS.items():
        if who == "half" and not with_half:
            continue
        match = re.fullmatch(r"(cookie|authorization|x-[a-z0-9-]+):[ \t]*([!-~][ -~]*)", os.environ.get(variable, "").strip(), re.IGNORECASE)
        _need(match, f'환경 변수 {variable} 에 로그인을 넣으세요. 예: "Cookie: session=..." 또는 "Authorization: Bearer ..."')
        logins[who] = {match[1]: match[2]}
    values = [value for login in logins.values() for value in login.values()]
    _need(len(set(values)) == len(values), "두 환경 변수에 같은 로그인이 들어 있습니다. 서로 다른 계정이어야 합니다.")
    # A page that only knows cookies takes a token for no login at all, and that would look like a refusal
    _need({*map(str.lower, logins["a"])} == {*map(str.lower, logins["b"])},
          "TEST_LOGIN_A 와 TEST_LOGIN_B 는 같은 종류여야 합니다. 둘 다 Cookie: 로 시작하거나 둘 다 Authorization: 으로 시작하게 넣으세요.")
    return logins


def _readable(answer: Answer) -> bool:
    return answer.complete or len(answer.body) == MAX_BYTES  # the first part of a big file is enough to compare


def _denied(answer: Answer, config: dict) -> bool:
    return bool(_found(answer, config["denied"]))


def owner_problem(answer: Answer | str, own_text: str | None, config: dict, key: str = "own_text 에", columns: bool = False) -> str:
    """Why the answer to the owner proves nothing, or ''. `key`: where the settings have the text."""
    if isinstance(answer, str):
        return answer
    if answer.status != 200:
        return f"열려야 하는데 답이 {answer.status}입니다. 로그인이 만료됐거나 주소가 틀렸습니다."
    if not answer.body.strip() or not _readable(answer):
        return "답이 비어 있거나 끝까지 오지 않았습니다."
    if _denied(answer, config):
        return "denied_texts 의 글자가 보입니다. 로그인이 만료됐거나, 늘 보이는 글자를 적었습니다."
    if own_text and not _found(answer, [own_text], columns):
        return (f"{key} 적은 글자가 보이지 않습니다. 로그인이 만료됐거나, 열어 본 주소나 적은 글자가 틀렸거나, 화면이 일부를 * 로 가립니다. "
                "브라우저에서는 보인다면 화면이 내용을 나중에 따로 받아 오는 것이니, 그 주소(API)를 적으세요.")
    return ""


def judge(own: Answer, other: Answer | str, own_text: str | None, config: dict, url: str) -> tuple[str, str]:
    """Was the other one refused? `own`: what the owner sees at the same address."""
    if isinstance(other, str):
        return UNKNOWN, other
    # The content counts before the status: some programs answer "go to the login page" and send the data as well
    if other.body == own.body or own_text and _found(other, [own_text]):
        return DANGER, f"주인과 같은 내용이 열립니다({other.status})."
    if not _readable(other):
        return UNKNOWN, f"답이 끝까지 오지 않았습니다({other.status})."
    if other.status in (401, 403, 404):
        return OK, f"막혀 있습니다({other.status})."
    if 300 <= other.status < 400:
        target = absolute(url, other.headers.get("Location", ""))
        for login in filter(None, (config["login"], config["half"])):  # or "first pass the second factor"
            if target.startswith(login) and target[len(login):][:1] in ("", "?", "&", "#"):
                return OK, f"로그인 화면으로 보냅니다({other.status})."
        shown = re.split("[?#]", target)[0]
        return WARNING, f"다른 주소로 보냅니다({other.status}, {shown}). 로그인 화면이 맞으면 login_page 에 적으세요."
    if 200 <= other.status < 300:
        if other.body.strip() == b"[]":  # an API like the one of Supabase leaves out the rows that the reader may not see
            return OK, f"빈 목록만 옵니다({other.status})."
        if _denied(other, config):
            return OK, f"거절하는 글이 보입니다({other.status})."
        return WARNING, (f"열리지만 내용이 주인의 것과 다릅니다({other.status}). 직접 보고, 거절하는 글이면 denied_texts 에, "
                         "주인만 볼 글자는 own_text 에 적으세요.")
    return UNKNOWN, f"예상하지 않은 답입니다({other.status})."


def judge_shared(page: Answer, other: Answer | str, entry: dict, config: dict) -> tuple[str, str]:
    """Others may open this page. Does the answer carry along what only the owner may see? `page`: what the owner gets."""
    if isinstance(other, str):
        return UNKNOWN, other
    if sent := _found(other, entry["hidden_texts"]):
        return DANGER, (f"주인만 볼 글자가 함께 전송됩니다(hidden_texts 의 {sent}번째). 화면에서 가려도 받는 기기에서는 읽을 수 있습니다. "
                         "objectAccess.js 의 createFieldView 로 필요한 항목만 보내세요.")
    if sent := _found(other, entry["hidden_texts"], columns=True):
        return WARNING, f"주인만 볼 글자가 여러 칸으로 나뉘어 전송되는 것 같습니다(hidden_texts 의 {sent}번째). 전화번호 세 칸, 주소 두 칸처럼 나뉘어 있는지 직접 보세요."
    if not 200 <= other.status < 300:
        return judge(page, other, None, config, entry["url"])
    if not other.complete:  # the first part does not show what is in the rest
        return UNKNOWN, f"답이 너무 크거나 느리거나 압축돼 있어 내용을 다 보지 못했습니다({other.status})."
    if _denied(other, config):
        return OK, f"거절하는 글이 보입니다({other.status})."
    if not _found(other, [entry["shown_text"]]):  # an empty frame or an error page does not hold the phone number either
        return UNKNOWN, f"열리지만 shown_text 에 적은 글자가 없어 A의 것인지 알 수 없습니다({other.status}). 직접 보고, 거절하는 글이면 denied_texts 에 적으세요."
    return OK, "가려야 할 글자가 전송되지 않습니다."


def run(config: dict, logins: dict[str, dict[str, str]]) -> list[str]:
    """Try everything, print each result and return the levels."""
    levels = []

    def report(level: str, name: str, text: str) -> None:
        levels.append(level)
        print(f"[{level}] {name}: {text}", flush=True)

    def ask(who: str, url: str) -> Answer | str:
        time.sleep(PAUSE)
        return visit(url, {config["host"]}, {"User-Agent": f"{DEFAULT_UA} two-account-check", "Accept": "*/*", **logins[who]})

    def logins_work() -> bool:
        """An expired login is refused everywhere, and that would look like a pass."""
        problems = []
        for who, key in (("a", "belongs_to_a"), ("b", "belongs_to_b")):
            entry = config["groups"][key][0]
            if problem := owner_problem(ask(who, entry["url"]), entry.get("own_text"), config):
                problems.append((f"{entry['name']}, {WHO[who]}", problem))
        if config["half"]:
            answer = ask("half", config["half"])
            problem = owner_problem(answer, None, config)
            if not problem and judge(answer, ask("nobody", config["half"]), None, config, config["half"])[0] != OK:
                problem = "로그인 없이도 열려서, 이 로그인이 살아 있는지 알 수 없습니다. 비밀번호를 통과해야 열리는 주소를 적으세요."
            if problem:
                problems.append((f"half_login_page, {WHO['half']}", problem))
        for name, problem in problems:
            report(UNKNOWN, name, problem)
        return not problems

    if config["denied"] and config["login"] != config["front"]:  # an open order with the word 로그인하기 in its menu would pass
        front = ask("nobody", config["front"])
        if isinstance(front, Answer) and front.status == 200 and _denied(front, config):
            report(UNKNOWN, "denied_texts", "로그인하지 않은 첫 화면에도 들어 있는 글자가 있습니다. 메뉴의 글자가 아니라 거절할 때만 보이는 글을 적으세요. "
                                            "첫 화면이 로그인 화면이면 login_page 에 / 를 적으세요.")
            return levels
    if not logins_work():
        print("로그인이 되지 않으면 이 시험은 아무 뜻이 없어 여기서 멈췄습니다.")
        return levels
    for key, (owner, strangers) in GROUPS.items():
        for entry in config["groups"][key]:
            url, own_text = entry["url"], entry.get("own_text")
            own = ask(owner, url)
            if problem := owner_problem(own, own_text, config):
                report(UNKNOWN, f"{entry['name']}, {WHO[owner]}", problem)
                continue
            for who in strangers:
                level, text = judge(own, ask(who, url), own_text, config, url)
                report(level, f"{entry['name']}, {WHO[who]}", text + (f" {FIX[who]}" if level == DANGER else ""))
    for entry in config["shared"]:
        own, page = ask("a", entry["own_url"]), ask("a", entry["url"])
        # A mistyped number or a wrong address shows no secret to the others either, and that would look like a pass
        texts = [("own_path", own, f"hidden_texts 의 {number}번째에", text) for number, text in enumerate(entry["hidden_texts"], 1)]
        texts.append(("path", page, "shown_text 에", entry["shown_text"]))
        problems = {f"{where}: {problem}" for where, answer, key, text in texts if (problem := owner_problem(answer, text, config, key, where == "own_path"))}
        for problem in sorted(problems):
            report(UNKNOWN, f"{entry['name']}, {WHO['a']}", problem)
        if problems:
            continue
        for who in ("b", "nobody"):
            level, text = judge_shared(page, ask(who, entry["url"]), entry, config)
            report(level, f"{entry['name']}, {WHO[who]}", text)
    if not logins_work():
        print("시험하는 동안 로그인이 끊겼습니다. 위의 '통과'는 믿을 수 없으니 새로 로그인해 다시 하세요.")
    return levels


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="시험용 계정 두 개로 남의 정보가 열리는지 확인합니다. 시험 서버에서, 배포할 때마다 실행하세요.")
    ap.add_argument("config", metavar="설정파일", help="templates/sme-ops/two-accounts.example.json 을 복사해 고친 파일")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("설정 파일 하나를 적어야 합니다. --help 를 붙이면 사용법이 나옵니다.", file=sys.stderr)
        raise
    try:
        config = read_config(_read(pathlib.Path(args.config)))
        logins = read_logins(bool(config["half"]))
    except ValueError as exc:
        print(f"확인하지 못했습니다. {exc}", file=sys.stderr)
        return 2
    levels = run(config, logins)
    print(f"모두 {len(levels)}건: " + ", ".join(f"{level} {levels.count(level)}" for level in (OK, DANGER, WARNING, UNKNOWN)))
    if levels.count(OK) == len(levels):
        return 0
    print("통과가 아닙니다. '위험'은 배포하기 전에 고치고, '주의'와 '확인 못함'은 직접 열어 보세요.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
