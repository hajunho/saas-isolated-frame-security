"""Finds access keys before they leave the company (Python 3.11+ stdlib).

What it checks: source code and settings, finished front-end files, everything that was ever added to
a git repository, and the names of files that are about to be committed.

WHY: keys were written into source code. An attacker who had got hold of one developer's token read the
code, used the keys in it and copied the customer database.

    python secret_scan.py files .         source code and settings (without .git, node_modules and links)
    python secret_scan.py build dist      finished front-end files, which everybody can download
    python secret_scan.py history         every line ever added, on all branches and in undone commits
    python secret_scan.py names           file names from standard input, for .git/hooks/pre-commit:
        git diff --cached --quiet --diff-filter=d && exit 0      # this commit only deletes files
        git diff --cached --name-only --diff-filter=d -z | python secret_scan.py names

A key that was found must be replaced at the provider. Deleting it from the code is not enough: the
history and other people's copies still contain it.

Keys that are made for the browser are not reported: sb_publishable_ and the old `anon` key of Supabase,
pk_live_ and live_ck_ of payment services. They are only safe when the database checks who is asking
(templates/sme-ops/APP_BEFORE_RELEASE.md).

--allow FILE: known harmless values, one SHA-256 per line, as printed with each finding. Write who
checked it and why behind a #. So the list itself never contains a value.

Exit code: 0 = everything checked and nothing found, 1 = something must be fixed or a file has more than 50 MB,
2 = could not check.

Honest limit: it misses unknown key formats, encoded keys (base64, Kubernetes secrets), and keys in binary
files, commit messages or commits that this copy does not have. It misses passwords with less than 16
characters, without a digit, with a space, a bracket or one of the signs , : ; | ' " \\ in them, with a word such
as "test" in them, in the form of a name (shop-admin-2024-pass), behind a name that goes on after the word
(passwordOfTheShop), or at the end of 500 signs without a space, such as a very long address. GitHub push protection or a dedicated scanner sees more kinds. Keep the output inside the
company: whoever has the SHA-256 of a weak password can guess the password.
"""
from __future__ import annotations

import argparse
import base64
import codecs
import hashlib
import itertools
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Collection, Iterable, Iterator

MAX_BYTES = 50 * 1024 * 1024
HEAD = 8000  # bytes at the beginning that show whether a file is binary, as in git
MAX_KEYS_SHOWN = 50
MAX_PLACES_SHOWN = 5

JWT = "로그인 토큰(JWT)"
# No \b in front: keys also turn up as `backup_AKIA...` or `token%3Dghp_...`. Where the prefix is short,
# a letter or digit before it means another word (`helpdesk-admin-...`).
RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((kind, re.compile(rx)) for kind, rx in (
    # The match has to contain the key itself: the first line alone is the same for every key, so one
    # harmless key on the allow list would allow them all. A mere mention of that line is no finding.
    ("개인키", r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:(?!-----)[\s\S]){0,300}?[A-Za-z0-9+/=]{40}[^-]{0,20000}"
               r"|Private-Lines: \d+\s+[A-Za-z0-9+/=]{40,}"),  # PuTTY
    ("AWS 접속키", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ("GitHub 토큰", r"gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ("Google API 키", r"AIza[0-9A-Za-z_-]{30,}"),
    ("Google OAuth 비밀값", r"GOCSPX-[0-9A-Za-z_-]{16,}"),
    ("Slack 토큰", r"xox[a-eoprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}"),
    ("Anthropic 키", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("OpenAI 키", r"(?<![A-Za-z0-9])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})"),
    ("결제 비밀키", r"(?<![A-Za-z0-9])(?:(?:sk|rk)_(?:live|test)|(?:live|test)_g?sk)_[A-Za-z0-9]{16,}"),
    ("Supabase 비밀 키", r"sb_secret_[A-Za-z0-9_-]{16,}"),
    ("Hugging Face 토큰", r"hf_[A-Za-z0-9]{30,}"),
    ("npm 토큰", r"npm_[A-Za-z0-9]{36}"),
    (JWT, r"eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    # Not `user:${DB_PASSWORD}@`, `user:<password>@` or `user:password@`
    ("비밀번호가 든 DB 주소", r"(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|oracle)(?:\+\w+)?://[^\s:@/\"'`]{0,64}:"
                             r"(?![$<{*\[]|%[(s]|비밀번호|(?i:your|change.?me|x+@|pass(?:word|wd)?@))[^\s/\"'`]{3,256}@"),
))
# What stands in manuals where the key belongs: sk-xxxxxxxx, xoxb-your-token, and AWS keys that end in EXAMPLE.
# (AKIAAAAAAAAA... is a font or a picture.) [\w-] ends at the first space or colon, so this never excuses a
# private key or a database address.
_PLACEHOLDER = re.compile(r"[\w-]*?(?:(\w)\1{7}|your[_-]|example)", re.IGNORECASE | re.ASCII)

# A long value behind one of these names, in the spelling of many languages
_NAME = (r"(?:pass(?:w(?:or)?d)?|pwd?|secret"
         r"|(?:access|account|api|auth|encryption|master|merchant|private|secret|service|sign(?:ing)?)[_-]?key"
         r"|(?:access|api|auth|bot|refresh)[_-]?token)"
         r"(?:_?\d{1,3}|_(?:main|sub|old|new|dev|prod|live|real|stage|staging|master|slave|admin|root|db))?")  # $db_password2
_QUOTED = r"([\"'`])([\w\-+/=.!@#$%^&*~?()]{16,}+)"
_ASSIGNMENT = re.compile(
    _NAME + r"(?:"
    # password: str = "...", {"password": "..."}, name="password" value="...", setPassword("..."), env.PASSWORD || "..."
    r"[\\\"'`\])]{0,3}\s*(?::\s*[&\w]+\s*=|value\s*=|=>|:=|[|?]{2}|[:=(])\s*[@bfnru]{0,2}\\?" + _QUOTED + r"\\?\1"
    # .env, .yml, .properties, Password=...; in a connection string, <password>...</password>. Only looked at (?=),
    # because the next name may be inside: password = env.PASSWORD || "...". The limit and the `}+`, which never
    # gives a character back, are for hostile files: password=password=password=...
    r"|(?<![\w\-+/=.!@#$%^&*~?]{500})(?:[ \t]*=[ \t]*(?!=)|:[ \t]+|>)(?=([\w\-+/=.!@#$%^&*~?]{16,5000}+)(?:[\s\"'`;<\\]|$)))"
    # define('PASSWORD', '...'), getenv("PASSWORD", "...")
    r"|\(\s*[\"'`][\w.-]*" + _NAME + r"[\"'`]\s*,\s*" + _QUOTED + r"\4",
    re.IGNORECASE | re.ASCII,
)
_WORD = r"[a-z]*+\d{0,4}+[a-z]*+"  # secret, v2, k8s, but not 9f8a7b6c: many keys are words followed by such a part
_HARMLESS = re.compile(
    r"(?i:example|sample|dummy|placeholder|your|xxxx|test|mock|fake|change.?me|localhost|process\.env)"
    r"|^\D+$|^[^A-Za-z]+$"  # no digit, or no letter
    rf"|^[#./]{{0,9}}{_WORD}(?:[._/-]++{_WORD})+$"  # words and paths: my-app.secret-name-2
    r"|^\$?[A-Z]+(?:_[A-Z0-9]+)+$"  # the name of a variable: $DB_PASSWORD_2
    # a place in the code, or an address: settings2.secretKey, /api/v1/changePassword
    r"|^(?=[\w$-]*[./])(?=.*(?:(?i:passw|secret|token|(?:api|private)_?key)|[a-z]Pwd?\b))[\w$./-]+$"
    r"|^ENC\("  # encrypted by jasypt
    r"|^(?:sb_publishable|pk_(?:live|test)|(?:live|test)_g?ck)_"  # made for the browser
)

_BAD_NAME = re.compile(
    r"(?:^|/)(?:[^/]*\.env|\.env\.[^/]*|[^/]*_(?:rsa|dsa|ecdsa|ed25519)[^/.]*|\.npmrc|[._]netrc|\.git-credentials"
    r"|[^/]*(?:credentials|secrets|service[-_]?account|client[-_]secret|firebase-adminsdk)[^/]*\.json"
    r"|[^/]*\.(?:pem|key|p8|p12|pfx|jks|keystore|ppk|sqlite3?|db|dump|sql|bak)(?:\.(?:gz|zip|7z|bz2|xz))?)$",
    re.IGNORECASE,
)
_GOOD_NAME = re.compile(r"(?:^|/)\.env\.example$", re.IGNORECASE)


@dataclass
class Result:
    checked: int = 0  # text files, commits or names
    binary: int = 0  # files that were not looked into
    found: list[tuple[str, str, str]] = field(default_factory=list)  # kind, place, value
    unreadable: list[str] = field(default_factory=list)


def fingerprint(value: str) -> str:
    """What the allow list holds instead of the value."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _encoding(data: bytes) -> str | None:
    """None for a binary file. UTF-16 is text, although every other byte is NUL: Windows PowerShell writes it with `>`."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return None if b"\0" in data[:HEAD] else "utf-8-sig"


def load_allow_list(path: str) -> set[str]:
    """Read one SHA-256 per line; text behind a # is a comment. Anything else is an error."""
    with open(path, "rb") as f:
        data = f.read()
    hashes = set()
    for number, line in enumerate(data.decode(_encoding(data) or "utf-8-sig", "replace").split("\n"), 1):
        entry = line.split("#", 1)[0].strip().lower()
        if not entry:
            continue
        if not re.fullmatch(r"[0-9a-f]{64}", entry):
            raise ValueError(f"허용 목록 {number}번째 줄이 SHA-256(64글자)이 아닙니다. 비밀값 자체를 적으면 안 됩니다.")
        hashes.add(entry)
    return hashes


def _matches(rx: re.Pattern[str], text: str) -> Iterator[tuple[int, str]]:
    """(line number, value) of every match."""
    line, counted = 1, 0
    for m in rx.finditer(text):
        line += text.count("\n", counted, m.start())
        counted = m.start()
        yield line, m[m.lastindex or 0]


def _supabase_role(token: str) -> str | None:
    """Old Supabase keys are JWTs with a role inside: `anon` is public, `service_role` opens the whole database."""
    body = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))) if len(body) < 2000 else None
    except (ValueError, RecursionError):
        return None
    return str(claims.get("role")) if isinstance(claims, dict) and claims.get("iss") == "supabase" else None


def scan_text(text: str, assignments: bool = True) -> list[tuple[str, int, str]]:
    """Return (kind, line number, value) for everything in `text` that looks like a key."""
    text = text.replace("\r\n", "\n")  # the same key has the same SHA-256 on Windows and Linux
    found = [(kind, line, value) for kind, rx in RULES for line, value in _matches(rx, text) if not _PLACEHOLDER.match(value)]
    roles = {value: _supabase_role(value) for kind, _, value in found if kind == JWT}
    known = {value for _, _, value in found}
    found = [("Supabase 비밀 키(service_role)" if roles.get(value) == "service_role" else kind, line, value)
             for kind, line, value in found if roles.get(value) != "anon"]
    if assignments:
        found += [
            ("코드에 적힌 비밀값", line, value)
            for line, value in _matches(_ASSIGNMENT, text)
            if value not in known and not _HARMLESS.search(value[:300])
        ]
    return found


def _is_link(path: str) -> bool:
    """A symbolic link, or a Windows junction, which os.walk() would follow."""
    try:
        info = os.lstat(path)
    except OSError:
        return False  # opening it fails as well, and that is reported
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == 0xA0000003


def _leads_out(top: str, link: str) -> bool:
    """Only read where a link points to: opening the target could already contact another computer."""
    target = re.sub(r"^\\\\\?\\(?=\w:)", "", os.readlink(link))  # Windows writes \\?\C:\...
    target = os.path.abspath(os.path.join(os.path.dirname(link), target))
    return not any(Path(target).is_relative_to(folder) for folder in (os.path.abspath(top), os.path.realpath(top)))


def _files(top: str, skip: Collection[str], unreadable: list[str]) -> Iterator[str]:
    """`top` itself, or every file below it. Links below it are not followed. In finished front-end files (`skip` is
    empty) they are named, because everybody can download what lies behind them."""
    if not os.path.isdir(top):
        yield top
        return
    for folder, folders, names in os.walk(top, onerror=lambda exc: unreadable.append(str(exc.filename))):
        if not skip:
            unreadable.extend(path for path in (os.path.join(folder, name) for name in sorted(folders + names))
                              if _is_link(path) and _leads_out(top, path))
        folders[:] = sorted(f for f in folders if f not in skip and not _is_link(os.path.join(folder, f)))
        for path in (os.path.normpath(os.path.join(folder, name)) for name in sorted(names)):
            if not _is_link(path):
                yield path


def scan_files(paths: Iterable[str], assignments: bool = True, skip: Collection[str] = (".git", "node_modules")) -> Result:
    """Look into files, and into everything below folders."""
    result = Result()
    for top in paths:
        if not os.path.exists(top):
            raise ValueError(f"파일이나 폴더가 없습니다: {top}")
        for path in _files(top, skip, result.unreadable):
            try:
                if not stat.S_ISREG(os.stat(path).st_mode):
                    continue  # a pipe or a socket: opening it could wait forever
                with open(path, "rb") as f:
                    data = f.read(HEAD)
                    encoding = _encoding(data)
                    if not encoding:
                        result.binary += 1
                        continue
                    if os.fstat(f.fileno()).st_size > MAX_BYTES:
                        result.found.append(("검사하지 못함(50MB 넘음)", path, ""))
                        continue
                    data += f.read()
            except OSError:
                result.unreadable.append(path)
                continue
            result.checked += 1
            text = data.decode(encoding, "replace")
            result.found += [(kind, f"{path}:{line}", value) for kind, line, value in scan_text(text, assignments)]
    return result


def scan_build(folder: str) -> Result:
    """Look into finished front-end files. Nothing is skipped, because everybody can download all of it.
    Without the name = "value" rule: shortened code is full of false alarms."""
    return scan_files([folder], assignments=False, skip=())


def added_text(log: Iterable[bytes]) -> Iterator[tuple[str, str, str | None]]:
    """Yield (commit, file, added lines) for every hunk of `git log -p --cc --no-prefix` with the format
    `commit %H`. The text is None if the hunk is binary."""
    commit = path = ""
    columns = 0  # of +, - or space before a line: one per parent commit, 0 outside a hunk
    added: list[bytes] = []
    head, encoding = b"", None  # the beginning of the added lines, and what it says about the rest
    for line in itertools.chain(log, [b"diff "]):  # the last entry ends the last hunk
        if line.startswith((b"commit ", b"diff ", b"@@")):
            if head:
                yield commit, path, b"".join(added).decode(encoding, "replace") if encoding else None
            added, head = [], b""
            columns = max(0, len(line) - len(line.lstrip(b"@")) - 1)
            if line.startswith(b"commit "):
                commit = line[7:].decode("ascii", "replace").strip()
            elif line.startswith(b"diff "):
                path = line[5:].decode("utf-8", "replace").strip()  # until the +++ line, which may be missing
        elif columns:
            # Inside a hunk every line has its columns in front, so `+++ x` is an added line `++ x` here.
            # A private key that was replaced keeps its first line: git shows that one as unchanged.
            signs = line[:columns]
            if b"+" in signs or (b"PRIVATE KEY" in line and b"-" not in signs):
                if len(head) < HEAD:
                    head += line[columns:]
                    encoding = _encoding(head)
                if encoding:
                    added.append(line[columns:])
        elif line.startswith(b"+++ "):
            path = line[4:].decode("utf-8", "replace").strip()
        elif line.startswith(b"Binary files "):  # only in merges, because of --text
            head, encoding = line, None


def scan_history(repo: str = ".") -> Result:
    """Look at everything that was ever added to a git repository, on all branches."""
    # Windows starts a git.exe that lies in the current folder, unless this is set
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    # Most options undo git settings that would hide or reshape lines. --reflog: commits that were undone here,
    # but perhaps after they had been pushed. --no-replace-objects: "git replace" hides a commit only in this
    # copy. --text: a .gitattributes file may call a text file binary, such as *.min.js
    git = ["git", "--no-replace-objects", "-C", repo,
           "-c", "core.quotePath=false", "-c", "log.showRoot=true", "-c", "diff.relative=false"]
    log = ["log", "--all", "--reflog", "-p", "--cc", "-U3", "--text", "--no-color", "--no-ext-diff", "--no-textconv",
           "--no-prefix", "--no-show-signature", "--format=commit %H"]
    result = Result()
    commits, binary = set(), set()
    try:
        shallow = subprocess.run([*git, "rev-parse", "--is-shallow-repository"], stdout=subprocess.PIPE)
        if shallow.returncode:
            raise ValueError(f"git 저장소로 읽을 수 없습니다: {repo}")
        if shallow.stdout.strip() != b"false":
            raise ValueError("기록의 일부만 받은 저장소입니다. git fetch --unshallow 로 모두 받은 뒤 다시 하세요. (GitHub Actions: fetch-depth: 0)")
        with subprocess.Popen([*git, *log], stdout=subprocess.PIPE) as process:
            for commit, path, text in added_text(process.stdout or ()):
                if text is None:
                    binary.add((commit, path))
                    continue
                commits.add(commit)
                result.found += [(kind, f"커밋 {commit[:12]} {path}", value) for kind, _, value in scan_text(text)]
    except FileNotFoundError:
        raise ValueError("git 프로그램을 찾을 수 없습니다.") from None
    if process.returncode:
        result.unreadable.append("git 기록의 나머지(git 이 중간에 멈췄습니다)")
    result.checked, result.binary = len(commits), len(binary)
    return result


def scan_names(names: Iterable[str]) -> Result:
    """Refuse file names that do not belong in a repository. Without -z git prints some names in quotes."""
    names = [name.strip() for name in names if name.strip()]
    plain = {name: name.strip('"').replace("\\", "/") for name in names}
    bad = [name for name in names if _BAD_NAME.search(plain[name]) and not _GOOD_NAME.search(plain[name])]
    return Result(checked=len(names), found=[("저장소에 넣으면 안 되는 파일", name, name) for name in bad])


_KEY_ADVICE = """이렇게 하세요.
 1. 키를 발급한 곳에서 새 키를 받아 바꿔 넣고, 찾은 키는 바로 폐기하세요. 비밀번호도 새로 바꾸세요.
    코드에서 지우는 것만으로는 부족합니다. 지난 기록과 다른 사람이 가진 사본에 그대로 남아 있습니다.
    비밀 키가 이미 공개됐다면 서비스가 잠깐 멈추더라도 폐기부터 하세요.
 2. 새 키는 코드에 적지 말고 서버에만 두세요. 브라우저가 내려받는 파일에 든 값은 누구나 볼 수 있습니다.
 3. 공개돼도 괜찮은 값이 확실하면 그 SHA-256 을 허용 목록 파일에 한 줄로 적고 --allow 로 지정하세요.
    화면에 꼭 넣어야 하는 지도 키는 발급한 곳에서 우리 사이트와 지도 기능에만 쓰이게 제한한 뒤에 적으세요."""
_NAME_ADVICE = """이렇게 하세요.
 1. 커밋에서 빼세요: git rm --cached 파일이름 (내 컴퓨터에 있는 파일은 그대로 남습니다)
 2. .gitignore 에 적어 두면 다시 올라가지 않습니다.
 3. 전에 올린 적이 있으면 안에 든 키와 비밀번호를 새로 바꾸세요. 파일을 지우는 것만으로는 부족합니다.
    지난 기록과 다른 사람이 가진 사본에 그대로 남아 있습니다.
    서버와 동료의 컴퓨터에서는 다음 git pull 때 이 파일이 지워지니, 먼저 따로 복사해 두세요.
 4. 올려도 되는 파일이 확실하면 그 SHA-256 을 허용 목록 파일에 한 줄로 적고 --allow 로 지정하세요."""


def _print_findings(found: list[tuple[str, str, str]]) -> None:
    """One entry per value, because one value is one key to replace, however often it was written down."""
    places: dict[tuple[str, str], dict[str, None]] = {}
    for kind, place, value in found:
        places.setdefault((kind, value), {})[place] = None
    for (kind, value), known_places in itertools.islice(places.items(), MAX_KEYS_SHOWN):
        where = list(known_places)
        more = f" 외 {len(where) - MAX_PLACES_SHOWN}곳" if len(where) > MAX_PLACES_SHOWN else ""
        print(f"[{'발견' if value else '확인 못함'}] {kind}: {', '.join(where[:MAX_PLACES_SHOWN])}{more}")
        if value:
            masked = "" if value == where[0] else f"{value[:4]}… ({len(value)}자), "
            print(f"       {masked}SHA-256 {fingerprint(value)}")
    print(f"모두 {len(places)}건입니다." + (f" 앞의 {MAX_KEYS_SHOWN}건만 보여 줍니다." if len(places) > MAX_KEYS_SHOWN else ""))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--allow", metavar="파일", help="해롭지 않다고 확인한 값의 SHA-256 을 한 줄에 하나씩 적은 파일")
    ap = argparse.ArgumentParser(description="접속키가 회사 밖으로 나가기 전에 찾습니다.")
    modes = ap.add_subparsers(dest="mode", required=True)
    modes.add_parser("files", parents=[common], help="소스 코드와 설정 파일").add_argument("paths", nargs="+", metavar="경로")
    modes.add_parser("build", parents=[common], help="완성된 화면 파일(누구나 내려받는 파일)").add_argument("folder", metavar="폴더")
    modes.add_parser("history", parents=[common], help="git 기록 전체").add_argument("repo", nargs="?", default=".", metavar="저장소")
    modes.add_parser("names", parents=[common], help="표준 입력으로 받은 파일 이름(커밋 직전 검사)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("무엇을 검사할지 먼저 적어 주세요. 예) python secret_scan.py files 소스폴더", file=sys.stderr)
        raise

    try:
        allowed = load_allow_list(args.allow) if args.allow else set()
        if args.mode == "files":
            result, unit = scan_files(args.paths), "글자 파일"
        elif args.mode == "build":
            result, unit = scan_build(args.folder), "글자 파일"
        elif args.mode == "history":
            result, unit = scan_history(args.repo), "커밋"
        else:
            data = sys.stdin.buffer.read()
            text = data.decode(_encoding(data) or "utf-8-sig", "replace")
            result, unit = scan_names(re.split(r"[\0\n]", text)), "파일 이름"
    except (OSError, ValueError) as exc:
        reason = f"읽을 수 없는 파일입니다: {exc.filename}" if isinstance(exc, OSError) else exc
        print(f"검사하지 못했습니다. {reason}", file=sys.stderr)
        return 2

    # A file that could not be checked has no value, so no list can excuse it
    found = [f for f in result.found if not f[2] or fingerprint(f[2]) not in allowed]
    for path in result.unreadable:
        print(f"[확인 못함] 읽지 못했습니다: {path}")
    if found:
        _print_findings(found)
        if any(value for _, _, value in found):
            print(_NAME_ADVICE if args.mode == "names" else _KEY_ADVICE)
        if not all(value for _, _, value in found):
            print("50MB가 넘는 파일은 내용을 보지 않았습니다. 필요 없는 파일이면 빼고, 필요하면 나눠서 검사하세요.")
        return 1
    if result.unreadable or not result.checked:
        reason = "읽지 못한 것이 있습니다." if result.unreadable else f"검사할 {unit}이 하나도 없습니다."
        print(f"통과가 아닙니다. {reason}", file=sys.stderr)
        return 2
    limit = "파일의 내용은 보지 않았습니다." if args.mode == "names" else "이 도구가 모르는 형식의 키는 찾지 못합니다."
    print(f"통과: {unit} {result.checked}개를 검사했고 걸린 것이 없습니다. {limit}")
    if result.binary:
        print(f"그림이나 압축 파일 같은 이진 파일 {result.binary}개는 내용을 보지 않았습니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
