"""Find files that must not lie in the public folder of a web site (Python 3.11+ stdlib only).

What it checks: database backups and database files, archives with such files or with program code inside, settings
and keys (.env, private keys), developer folders (.git, .svn, .vscode), old copies of programs that the server
shows as text (config.php.bak, and dbconn.inc or an .ini file with a password), pages that open a database or show
the settings of the server (adminer.php, phpinfo) and log files. A backup under another name is recognised by its
first bytes. With --documents it also finds lists with ten or more phone numbers, mail addresses or accounts, or
with one registration or card number. With --access-log it says whether somebody already downloaded a file. It only
reads, and from inside a file it shows nothing except the name of one file in an archive.

What to do with a find: move it out of the web folder at once, as long as it lies there everybody can download it.
Do not delete it, it is evidence. Then look in the access log. A file that was moved is still found there if you
run the check on the folder to which it was moved and it has the same place in it (backup/shop.sql).

Why: in its report on the second half of 2026 KISA, the Korean security agency, describes seven leaks in which a
database backup had stayed in the web folder. The backups had been made between 2009 and 2024. No attack is needed
for this: whoever knows or guesses the name can download the file.

How to run, on the web server, after every move or update of the site. If you rent web space, copy the folder with
all hidden files to your PC and run it there. This file needs the folders ops-python and backend-python-fastapi:
keep them together, and outside of the web folder.

    python web_folder_check.py /var/www/html --access-log /var/log/nginx/access.log*
    python web_folder_check.py C:/inetpub/wwwroot --exclude logs --access-log C:/inetpub/logs/LogFiles/W3SVC1/*.log
    python web_folder_check.py /var/www/html --documents

--exclude takes names below the folder. --url-prefix is the address of the folder if it is not "/". The log may be
the usual one of nginx and Apache or the one of IIS, also packed with gzip. Exit code 0: nothing found. 1: somebody
has to look. 2: nothing found, but it could not look at everything, or the command was wrong.

Honest limit: a backup stays unseen if it is encrypted under another name, or if it is named like a page, a picture
or an office document, because those are not opened. Of the PHP files only very short and very long ones are opened,
to find phpinfo and Adminer under other names. 7z, rar, alz, egg and zst archives are named but cannot be opened.
Of a very large archive only the first part is read, and the list says so. Text in pictures is not read. Test files
of packages in vendor and node_modules are skipped. Passwords in other settings and programs are the job of
secret_scan.py. It does not know the rules of the web server: a file in the list may already be refused to visitors
(see outside_check.py). Links that lead out of the folder are named but not followed. The log only tells about the
days it covers, and about downloads by way of this address. Some servers answer every unknown address with their
start page: such an answer looks like a download, therefore compare the amount that was sent with the size of the
file. Behind a proxy the log may name the proxy instead of the visitors.
"""
from __future__ import annotations

import argparse
import bz2
import contextlib
import datetime
import glob
import gzip
import lzma
import os
import re
import sys
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Collection, Iterable, Iterator, Optional, Sequence, Union
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from file_integrity import _is_link, _open_file, excluded_paths, walk  # noqa: E402
from publish_check import OFFICE_FILES, check_file, count_values, decode  # noqa: E402

DANGER, LOOK, UNSEEN, NOTE = "위험", "확인", "확인 못함", "참고"
LABELS = {
    "db": (DANGER, "DB(회원, 주문 같은 자료를 모아 둔 곳)의 백업이나 원본 파일"),
    "packed": (DANGER, "DB 백업, 설정, 프로그램 가운데 하나가 든 압축 파일"),
    "secret": (DANGER, "비밀번호나 키(비밀번호처럼 쓰는 긴 글자)를 적어 두는 파일"),
    "developer": (DANGER, "개발 도구가 만든 폴더. 프로그램 내용이나 서버 접속 정보가 들어 있을 수 있음"),
    "copy": (DANGER, "프로그램이나 설정의 옛 사본. 주소를 열면 안에 적힌 비밀번호까지 그대로 보일 수 있음"),
    "tool": (DANGER, "인터넷 창에서 DB를 열거나 서버 설정을 보여 주는 도구"),
    "personal": (DANGER, "개인정보가 든 문서"),
    "plain": (LOOK, "비밀번호가 적힌 설정 파일(.inc, .ini 등). 주소를 열었을 때 안의 글자가 그대로 보이지 않는지 확인"),
    "archive": (LOOK, "압축 파일. 방문자에게 주려고 둔 것인지 확인"),
    "old": (LOOK, "이름이 백업인 파일. 무엇인지 확인"),
    "log": (LOOK, "프로그램이 적어 둔 기록 파일. 방문자의 개인정보가 적혀 있을 수 있음"),
    "link": (LOOK, "이 폴더 밖으로 이어진 링크(다른 폴더를 여기서 보이게 한 것). 그 안은 보지 않았으니 따로 검사"),
    "document": (UNSEEN, "이 도구가 읽지 못하는 문서. 열어서 개인정보가 있는지 직접 확인"),
    "unread": (UNSEEN, "열지 못했거나 끝까지 읽지 못한 것"),
    "records": (UNSEEN, "열지 못했거나 다 읽지 못한 접속기록. 거기에 내려받은 기록이 있을 수 있으니 홈페이지를 맡은 사람에게 그 파일을 직접 봐 달라고 하세요"),
    "address": (UNSEEN, "접속기록에 파일이 나간 적이 없는 주소. 이 폴더가 보이는 주소가 맞는지 --url-prefix 를 확인"),
    "schema": (NOTE, "표의 모양만 있고 자료는 없는 .sql 파일. 보통 프로그램에 딸려 옴"),
}
# What a web site consists of. The first bytes of every other file are read.
_ORDINARY_RX = re.compile(
    r"\.(?:html?|css|[cm]?js|map|php\d?|phtml|jspx?|aspx?|ascx|ashx|asmx|png|jpe?g|gif|webp|avif|svgz?|ico|bmp|woff2?|ttf|otf|eot"
    r"|mp[34]|webm|mov|wav|pdf|docx?|xls[xm]?|pptx?|hwpx?|od[tsp]|epub|apk|wasm|swf|class|dll|md|rst)$|(?:^|/)(?:eh)?thumbs\.db$",
    re.IGNORECASE)
_SOURCE_RX = re.compile(r"\.(?:pyc?|rb|java|kt|go|cs|vb|pl|sh|ps1|tsx?|jsx|vue|json|xml|ya?ml|properties)$", re.IGNORECASE)  # may contain SQL
_TEMPLATE_RX = re.compile(r"\.(?:example|sample|template|dist|default|stub|in)$", re.IGNORECASE)
_SECRET_RX = re.compile(
    r"(?:^|/)(?:\.env[^/]*|(?!(?:example|sample)\.)[^/]+\.env|\.htpasswd[^/]*|\.npmrc|\.pypirc|\.netrc|\.pgpass|\.my\.cnf|\.git-credentials|\.aws/credentials"
    r"|\.(?:bash|mysql|psql)_history|id_(?:rsa|dsa|ecdsa|ed25519)|(?:docker-)?compose[^/]*\.ya?ml|application[^/]*\.(?:properties|ya?ml)"
    r"|appsettings[^/]*\.json|[^/]*(?:credentials|service-?account|adminsdk)[^/]*\.json|[^/]+\.(?:pfx|p12|jks|keystore|ppk|ovpn|kdbx))$",
    re.IGNORECASE)
_TOOL_RX = re.compile(r"(?:^|/)(?:adminer[^/]*|bigdump|phpmyadmin[^/]*/index|config\.sample\.inc)\.php$", re.IGNORECASE)
# In the next four something may follow: config.php_20260101, shop.sql.gz.old, site.bak2, access.log.1
_COPY_RX = re.compile(
    r"\.(?:php\d?|phtml|inc|jspx?|aspx?|ascx|ashx|asmx|cgi|py|rb|java|conf|config|ini|ya?ml|properties)(?![a-z0-9])[^/]+$", re.IGNORECASE)
_DB_RX = re.compile(
    r"\.(?:sql|dump|dmp|bacpac|mdf|ndf|ldf|sqlite3?|db3?|mdb|accdb|ibd|frm|my[di]|rdb|bson|pgdump|wpress|daf|jpa)(?![a-z0-9])[^/]*$",
    re.IGNORECASE)
_OLD_RX = re.compile(r"\.(?:bak|backup|old|orig)(?![a-z])[^/]*$", re.IGNORECASE)
_LOG_RX = re.compile(r"(?:\.|error_|access_)log(?![a-z])[^/]*$", re.IGNORECASE)
_ARCHIVE_RX = re.compile(r"\.(?:zip|7z|rar|tar|t[abgx]z2?|gz|bz2|xz|zst|lz4|alz|egg|jar|war|ear)$", re.IGNORECASE)
_NAMES = ((None, _TEMPLATE_RX), ("secret", _SECRET_RX), ("tool", _TOOL_RX), (None, _ORDINARY_RX), (None, _SOURCE_RX),
          ("copy", _COPY_RX), ("db", _DB_RX), ("old", _OLD_RX), ("log", _LOG_RX), ("archive", _ARCHIVE_RX))
_PROGRAM_RX = re.compile(r"\.(?:php\d?|jspx?|aspx?|java|py|rb|cs|config|properties)$", re.IGNORECASE)
_DEVELOPER_RX = re.compile(r"(?:.*?/)??\.(?:git|svn|hg|idea|vscode)/")
# The keys and databases in there are published with the package and known to everybody
_PACKAGE_TEST_RX = re.compile(r"(?:^|/)(?:vendor|node_modules)/.+/(?:tests?|examples?|fixtures)/", re.IGNORECASE)

_ARCHIVE_START_RX = re.compile(
    rb"PK\x03\x04|\x1f\x8b\x08|BZh[1-9]1AY|\xfd7zXZ|7z\xbc\xaf\x27\x1c|Rar!|\x28\xb5\x2f\xfd|ALZ\x01|EGGA|.{257}ustar", re.DOTALL)
_PACKERS = {b"\x1f\x8b": gzip.open, b"BZh": bz2.open, b"\xfd7zXZ": lzma.open}
_KEY_RX = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\[rn]|\s)*(?:Proc-Type|[A-Za-z0-9+/]{30})")
_DUMP_RX = re.compile(
    rb"\A(?:SQLite format 3\x00|PGDMP|TAPE\x00|MSSQLBAK)"
    rb"|^(?:\xff\xfe|\xfe\xff|\xef\xbb\xbf)?-- (?:MySQL|MariaDB|phpMyAdmin SQL|PostgreSQL database(?: cluster)?) dump",
    re.IGNORECASE | re.MULTILINE)
_SQL_RX = re.compile(rb"\b(?:CREATE\s+TABLE|(?:INSERT|REPLACE)\s+(?:\w+\s+)?INTO|INSERT\s+\[)", re.IGNORECASE)
# A table, perhaps with its columns. In quotes a name may hold anything: `회원(탈퇴)`, [1) 성명], "my member"
_QUOTED = rb"`[^`\n]{1,400}`|\"[^\"\n]{1,400}\"|\[[^\]\n]{1,400}\]"
_TABLE = (rb"\s+(?:" + _QUOTED + rb"|[^\s(;`\"\[]++){1,7}"
          rb"\s*(?:\((?>(?:[^()`\"\[]++|" + _QUOTED + rb"|\([^()]*+\))*)\)\s*)?")
# Values have to follow: "Insert into post" is a button of WordPress, and INSERT ... SELECT * only copies a table
_ROWS_RX = re.compile(
    rb"\b(?:INSERT|REPLACE)(?:\s+\w+){0,2}(?:\s+INTO\b|(?=\s+\[))" + _TABLE
    + rb"(?:VALUES?\s*\(|SET\s+[`\"\[]?\w+[`\"\]]?\s*=|SELECT\s+(?:N?'|\d))"
    rb"|^COPY" + _TABLE + rb"FROM\s+stdin(?:\s+(?:WITH|CSV|DELIMITERS?|\()[^;]{0,200})?;",
    re.IGNORECASE | re.MULTILINE)
_PROGRAM_START_RX = re.compile(rb"(?:\xef\xbb\xbf)?\s*<(?:%|\?(?!xml))")
# ;<?php exit; ?> in front of the settings protects nothing where the server shows the file as text
_CODE_RX = re.compile(rb"(?<![;#])(?<![;#] )<(?:%|\?(?!xml)|!--|script|html|form)", re.IGNORECASE)
# Programs read these files, but many servers show them as text to everybody who knows the address. A translation
# also says password=Password, and pdf.js alone has a hundred of them.
_PLAIN_RX = re.compile(r"\.(?:inc|ini|conf|cnf|cfg|properties)$", re.IGNORECASE)
_LANGUAGE = r"(?:ko|kr|en|ja|jp|zh|cn|de|fr|es|it|pt|ru|vi|th|id)"
_TRANSLATION_RX = re.compile(  # a folder for languages, or a name with a language in it; message.ini is often the account for sending SMS
    rf"(?:^|/)(?:(?:lang(?:uages?)?|locales?|i18n)/.*|(?:lang(?:uages?)?|locales?|i18n|messages?)(?:/(?:.*/)?|[\w.-]*[._-]){_LANGUAGE}(?:[._-]\w+)?(?:/.*)?)"
    r"\.(?:ini|properties)$", re.IGNORECASE)
_PASS = (rb"(?<!by)(?<!com)(?:pass(?:w(?:or)?d)?|pwd?)"  # not bypass and compass
         rb"(?:_?\d{1,3}|_(?:main|sub|old|new|dev|prod|live|real|stage|staging|master|slave|admin|root|db))?")
_VALUE = (rb"(?!(?:pass(?:wor[dt]|wd)?|pwd?|your[\w-]*|true|false|null|none|yes|off)[:*]?(?:[\"'\s]|$)|\w+\((?:\w+\(|[\"'`$?:@#%{\\ ])|(?:ENC|(?:get)?env|(?:old_)?pass(?:word)?)\(|\\u|\{\$|[&+][\w.]+[&+][\"'])"
          rb"[!&*-:=-~][!#-&(-~]{2,}")  # three or more signs of a keyboard
_LOGIN_RX = re.compile(
    _PASS + rb"[\"'\])]{0,3}[ \t]*=>?[ \t]*[\"']" + _VALUE + rb"[\"']"  # $db_password = "...", Session("pwd") = "..."
    rb"|define[ \t]*\([ \t]*[\"']\w{0,40}" + _PASS + rb"[\"'][ \t]*,[ \t]*[\"']" + _VALUE + rb"[\"']"
    rb"|(?:[\"'][ \t]*|(?<=[^\s;]);[ \t]*|[\"'](?:\w+=[^\s\"']*[ \t]+){1,9})(?:password|pwd)[ \t]*=[ \t]*" + _VALUE +  # User ID=sa;Password=...
    rb"|(?:new[ \t]+\\?(?:mysqli|PDO)[ \t]*\(|(?:mysqli?|mssql|oci|odbc)_(?:real_|p)?connect[ \t]*\(|\.Open(?=[ \t]+(?:[\"'][^\"'\n]+[\"'][^\"'\n]*,[ \t]*(?:_[ \t]*\r?\n[ \t]*)?){2}[\"']))"  # server, user, password
    rb"(?:[^()\"']{0,40}[\"'][^\"']{1,200}[\"']){2}[^()\"']{0,40}[\"']" + _VALUE + rb"[\"']",
    re.IGNORECASE | re.MULTILINE)
_INI_LOGIN_RX = re.compile(  # also behind the sign of a comment, which a visitor can read as well
    rb"^(?:\xef\xbb\xbf|\xff\xfe|\xfe\xff)?[ \t]{0,20}[;#]{0,2}[ \t]{0,3}[\w.-]{0,40}" + _PASS + rb"[ \t]*=[ \t]*" + _VALUE
    + rb"(?:[ \t]+[;#].*)?[ \t]*\r?$", re.IGNORECASE | re.MULTILINE)
# phpinfo() without a login page in front of it: Gnuboard checks the administrator in the file that it includes
_TOOL_START_RX = re.compile(
    rb"(?!.*\b(?:include|require)).*(?<![/#*])(?<![/#*] )\bphpinfo\s*\(|<\?php\s*/\*\* Adminer", re.IGNORECASE | re.DOTALL)
HEAD, CHUNK = 4096, 1024 * 1024
FILE_SECONDS, FILE_BYTES = 5.0, 256 * CHUNK  # as much as one file may take
MANY = 10  # phone numbers, addresses and accounts in one document; one registration or card number is enough
SHOWN = 50  # names of one kind
CLOSED_FILES = (".pdf", ".hwp", ".doc", ".xls", ".ppt", ".xlsm", ".xlsb", ".cell", ".rtf")  # publish_check.py cannot read them


@dataclass
class Found:
    kind: str
    path: str
    size: int = 0
    day: str = ""
    detail: str = ""
    days: list[str] = field(default_factory=list)  # one entry for each download in the log
    visitors: set[str] = field(default_factory=set)
    sent: int = 0  # bytes


def judge_name(path: str) -> Optional[str]:
    """What the name of a file says about it. None = nothing special."""
    return next((kind for kind, rx in _NAMES if rx.search(path)), None)


def has_rows(fh: BinaryIO, part: bytes) -> bool:
    """False if SQL only describes tables, like the files that come with programs. `part` is what was read already."""
    wide = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}.get(part[:2])
    # Without the zeros UTF-16 looks like ASCII, but then half of a Korean letter can look like a bracket
    while not _ROWS_RX.search(part.decode(wide, "ignore").encode("ascii", "replace") if wide else part.replace(b"\x00", b"")):
        chunk = fh.read(CHUNK // 8)  # the clock is only looked at between two pieces
        if not chunk:
            return False
        part = part[-65536:] + chunk
    return True


def judge_content(fh: BinaryIO, path: str) -> Optional[str]:
    """What the start of a file says about it, whatever its name is."""
    start = fh.read(65536)
    if _KEY_RX.search(start):  # often behind two or three certificates
        return "secret"
    head = start[:HEAD]
    text = head.replace(b"\x00", b"")
    if _DUMP_RX.search(head) or _DUMP_RX.search(text):
        return "db"
    if _PROGRAM_START_RX.match(head) and (path.lower().endswith(".txt") or _OLD_RX.search(path)):
        return "copy"
    is_program = _PROGRAM_START_RX.match(head)
    if _PLAIN_RX.search(path) and not _TRANSLATION_RX.search(path):
        plain = start.replace(b"\x00", b"")
        is_code = _CODE_RX.search(plain) if path.lower().endswith(".inc") else is_program
        if _LOGIN_RX.search(plain) or not is_code and _INI_LOGIN_RX.search(plain):
            return "plain"
    is_source = _SOURCE_RX.search(path) or is_program and _PLAIN_RX.search(path)
    return "db" if _SQL_RX.search(text) and not is_source and has_rows(fh, start) else None


class _Limited:
    """A file that gives no more data after a while. A few bytes in an archive can become gigabytes, and tarfile
    would keep a file name of that size in memory."""

    def __init__(self, fh: BinaryIO) -> None:
        self.fh, self.until, self.left = fh, time.monotonic() + FILE_SECONDS, FILE_BYTES

    def read(self, size: int) -> bytes:
        self.left -= size
        if self.left < 0 or time.monotonic() > self.until:
            raise TimeoutError
        return self.fh.read(size)


def _zip_name(info: zipfile.ZipInfo) -> str:
    """Korean Windows writes names in cp949 without saying so, and zipfile takes them for cp437."""
    try:
        return info.filename if info.flag_bits & 0x800 else decode(info.filename.encode("cp437"))
    except ValueError:
        return info.filename


def look_into(fh: BinaryIO, path: str) -> tuple[str, str]:
    """(kind, first dangerous name or what could not be seen) of an archive."""
    seen, inner = False, ""
    try:
        start = fh.read(6)
        fh.seek(0)
        names: Iterable[str]
        if start.startswith(b"PK"):
            names = map(_zip_name, zipfile.ZipFile(fh).infolist())
        else:
            content = next((opener(fh) for magic, opener in _PACKERS.items() if start.startswith(magic)), fh)
            is_tar = content.read(HEAD)[257:262] == b"ustar"
            content.seek(0)
            if is_tar:
                names = (member.name for member in tarfile.open(fileobj=_Limited(content), mode="r|"))  # type: ignore[call-overload]
            elif content is fh:
                return "archive", "안을 볼 수 없음"
            else:
                return ("packed" if judge_content(_Limited(content), Path(path).stem) else "archive"), ""
        for name in names:
            seen, name = True, name[-300:].replace("\\", "/")  # some patterns are slow with a name of 65,000 characters
            kind = judge_name(name)
            if kind in ("db", "secret", "copy") or _DEVELOPER_RX.match(name) or _PROGRAM_RX.search(name):
                return "packed", f"안에 {name}"
            if kind == "archive":
                inner = inner or f"안에 압축 파일이 또 있음: {name}"
    except TimeoutError:
        return "archive", "너무 커서 끝까지 보지 못함"
    except Exception:  # broken data causes many kinds of errors
        return "archive", "깨져서 끝까지 보지 못함" if seen else "안을 볼 수 없음"
    return "archive", inner


def personal(full: str) -> str:
    """How much personal data a document holds, in Korean. Empty if there is little or nothing."""
    counts: dict[str, int] = {}
    findings, unseen = check_file(full)
    for _, kind, count in findings:
        counts[kind] = counts.get(kind, 0) + count
    strong = counts.keys() & {"kr_resident_or_foreigner_id", "payment_card_pan", "private_key_or_cloud_secret"}
    if strong or sum(counts.values()) >= MANY:
        return f"개인정보로 보이는 것 {sum(counts.values()):,}곳"
    if any(part.endswith(".xml") for part in unseen):  # the largest lists would pass as harmless
        raise ValueError("a part with text is too large or locked")
    return ""


def judge(full: str, path: str, size: int, documents: bool) -> tuple[Optional[str], str]:
    """(kind, remark) of one file. The kind is None if there is nothing to say. OSError or ValueError: cannot read it."""
    kind, low = judge_name(path), path.lower()
    if kind == "db" and low.endswith(".sql"):
        with _open_file(full) as fh:
            start = fh.read(HEAD)
            packed = b"\x00" in start and not start.startswith((b"\xff\xfe", b"\xfe\xff"))
            return ("db" if packed or has_rows(_Limited(fh), start) else "schema"), ""
    if kind in ("old", "archive") or (kind is None and not _ORDINARY_RX.search(path)):
        with _open_file(full) as fh:
            is_archive = kind == "archive" or _ARCHIVE_START_RX.match(fh.read(HEAD))
            fh.seek(0)
            if is_archive:
                kind, detail = look_into(fh, path)
                if kind == "archive" and low.endswith((".gz", ".zst")) and os.path.isfile(full.rpartition(".")[0]):
                    return None, ""  # app.js.gz beside app.js: many servers send the packed one
                return kind, detail
            kind = judge_content(_Limited(fh), path) or kind
    elif kind is None and low.endswith(".php") and (size <= 200 or size >= 100_000 or low.endswith("phpinfo.php")):
        with _open_file(full) as fh:  # reading all of them would take minutes
            kind = "tool" if _TOOL_START_RX.match(fh.read(HEAD)) else None
    if kind is None and documents:
        if low.endswith(CLOSED_FILES):
            return "document", ""
        is_licence = "licen" in low.rpartition("/")[2]  # names the authors of a program
        long_enough = size > 12  # for a registration number, and an empty file would be an error
        if long_enough and not is_licence and low.endswith((".csv", ".tsv", ".txt", *OFFICE_FILES)):
            detail = personal(full)
            return ("personal" if detail else None), detail
    return kind, ""


def _day(moment: float) -> str:
    try:
        return datetime.date.fromtimestamp(moment).isoformat()
    except (OSError, OverflowError, ValueError):  # Windows refuses days before 1970
        return ""


def leads_out(root: str, path: str) -> bool:
    """Only read where a link points to: opening the target could already contact another computer."""
    target = re.sub(r"^\\\\\?\\(?=\w:)", "", os.readlink(os.path.join(root, path)))  # Windows writes \\?\C:\...
    target = os.path.abspath(os.path.join(root, os.path.dirname(path), target))
    return not any(Path(target).is_relative_to(top) for top in (os.path.abspath(root), os.path.realpath(root)))


def check_folder(root: str, exclude: Collection[str] = (), documents: bool = False) -> tuple[list[Found], int]:
    """Return (what was found, number of files)."""
    found: dict[str, Found] = {}
    number = 0
    for path, st in walk(root, exclude):
        number += 1
        if folder := _DEVELOPER_RX.match(path):
            found.setdefault(folder[0], Found("developer", folder[0]))
            continue
        item = Found("unread", path)
        try:
            if st is None:
                found[path] = item
            elif _is_link(st):
                if leads_out(root, path):
                    found[path] = Found("link", path)
            elif not _PACKAGE_TEST_RX.search(path):
                item.size, item.day = st.st_size, _day(st.st_mtime)
                kind, item.detail = judge(os.path.join(root, path), path, st.st_size, documents)
                if kind:
                    item.kind = kind
                    found[path] = item
        except (OSError, ValueError):
            found[path] = item
    return list(found.values()), number


# The log that Apache keeps for several sites has the name of the site and its port in front
_COMMON_RX = re.compile(
    r'^(?:\S+:\d+ (?=\S+ \S+ \S+ \[))?(\S+) .*?\[(\d{2})/(\w{3})/(\d{4}):[^\]]{0,40}+\] "(?:(\w++) ((?>(?:[^\s"\\]++|\\.)+)))?(?>(?:[^"\\]++|\\.)*)" (\d{3}) (\d*)')
_MONTHS = {name: n for n, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def read_log(lines: Iterable[str]) -> Iterator[Union[str, tuple[str, str, str, int]]]:
    """(day, visitor, address, bytes) of every line, or the line itself if it cannot be read. The address is empty if no
    file was sent, for example to a scanner that did not even speak HTTP. Knows the log of nginx, Apache and IIS."""
    columns: list[str] = []
    for line in lines:
        if line.startswith("#"):  # IIS names its columns in the file
            if line.startswith("#Fields:"):
                columns = line.split()[1:]
            continue
        if not line.strip():
            continue
        if columns:
            row = dict(zip(columns, line.split()))
            when, visitor, method, address, status, sent = (
                row.get(name, "") for name in ("date", "c-ip", "cs-method", "cs-uri-stem", "sc-status", "sc-bytes"))
        elif match := _COMMON_RX.match(line):
            visitor, day, month, year, method, address, status, sent = match.groups()
            when = f"{year}-{_MONTHS.get(month, 0):02d}-{day}"
        else:
            when = status = ""
        was_sent = status in ("200", "206")
        if not (when and status) or was_sent and not address:
            yield line
        elif was_sent and method != "HEAD":  # HEAD only asks whether the file is there
            yield when, visitor, address, int(sent) if sent.isdecimal() and len(sent) < 16 else 0
        else:
            yield when, visitor, "", 0


def _ways(address: str) -> Iterator[str]:
    """An address in UTF-8, and as old Korean sites write it into the log (cp949)."""
    yield address
    with contextlib.suppress(UnicodeEncodeError):
        yield address.encode("cp949").decode("utf-8", "surrogateescape")


def add_downloads(found: list[Found], logs: Sequence[str], prefix: str = "/") -> Optional[tuple[str, str]]:
    """Write into `found` who downloaded the files, and add the logs that could not be read.

    Returns the first and the last day in the logs.
    """
    typed = unquote(prefix).strip("/")  # shop.old/data can be a folder, or a site and a folder: both are looked for
    prefix = unquote(re.sub(r"^\w+://[^/]*|^(?://)?[\w-]+(?:\.[\w-]+)+(?::\d+)?(?=/)", "", prefix)).strip("/")
    tops = tuple(way.replace("//", "/").casefold() for name in (prefix, typed) for way in _ways(f"/{name}/"))
    below = False
    wanted = {way.replace("//", "/"): item for name in (prefix, typed) for item in found for way in _ways(f"/{name}/{item.path}")}
    names = {way.rstrip("/").rsplit("/", 1)[-1].casefold() for way in wanted}
    any_case = {address.casefold(): item for address, item in wanted.items()}  # Windows does not care
    folders = [address for address in any_case if address.endswith("/")]
    first = last = ""
    for name in logs:
        lines = readable = served = 0
        is_named = False
        opener = gzip.open if name.lower().endswith(".gz") else open
        try:
            with opener(name, "rt", encoding="utf-8", errors="surrogateescape") as fh:
                for entry in read_log(fh):
                    lines += 1
                    if isinstance(entry, str):  # a line that cannot be read: does one of the files stand in it?
                        is_named = is_named or not names.isdisjoint(
                            (unquote(piece, errors="surrogateescape") if "%" in piece else piece).casefold()
                            for piece in re.split(r"[\s\"'/\\?&=]+", entry))
                        continue
                    readable += 1
                    day, visitor, address, sent = entry
                    served += bool(address)
                    first, last = min(first or day, day), max(last, day)
                    address = re.sub(r"^https?://[^/]*", "", address.split("?", 1)[0])
                    address = re.sub(r"/{2,}", "/", unquote(address, errors="surrogateescape"))  # like os.listdir()
                    low = address.casefold()
                    below = below or any(way.startswith(tops) for way in (low, low.replace("+", " ")))
                    item = (wanted.get(address) or any_case.get(low) or any_case.get(low.replace("+", " "))  # IIS writes + for a space
                            or next((any_case[f] for f in folders if low.startswith(f)), None))
                    if item:
                        item.days.append(day)
                        item.visitors.add(visitor)
                        item.sent += sent
        except (OSError, EOFError, zlib.error):  # missing, cut off or broken
            readable = -1
        missed = lines - readable
        if readable < 0:
            found.append(Found("records", name))
        elif is_named or missed > 1 + served // 20 or missed and not readable:  # perhaps another form from some day on
            found.append(Found("records", name, detail=f"{lines:,}줄 가운데 {missed:,}줄을 읽지 못함"
                               + (". 그 줄에 위의 파일 이름이 있음" if is_named else "")))
    if first and prefix and not below:  # silence would read like "nobody has downloaded it"
        found.append(Found("address", tops[0]))
    return (first, last) if first else None


def _size(count: int) -> str:
    return f"{count / 1e6:,.1f}MB" if count >= 1e6 else f"{max(count / 1e3, 0.1):,.1f}KB"


def _shown(path: str) -> str:
    """Names come from strangers in an upload folder: control characters could rewrite the screen, and a name may
    be a phone number itself."""
    parts = path.split("/")
    for n, part in enumerate(parts):
        with contextlib.suppress(ValueError):  # old servers keep Korean names in cp949
            part = decode(part.encode("utf-8", "surrogateescape"))
        parts[n] = f"{part[:4]}..." if count_values(part) else part
    return "".join(c if c.isprintable() else "?" for c in "/".join(parts))


def report(found: Sequence[Found], number: int, span: Optional[tuple[str, str]], asked_log: bool) -> str:
    lines = [f"파일 {number:,}개를 보았습니다."]
    for kind, (level, label) in LABELS.items():
        items = sorted((item for item in found if item.kind == kind), key=lambda i: (-len(i.days), i.path))
        shown = items[:3 if level == NOTE else SHOWN]
        if items:
            lines += ["", f"[{level}] {label}: {len(items):,}개"]
        for item in shown:
            facts = [_size(item.size)] if item.size else []
            facts += [f"저장한 날 {item.day}"] if item.day else []
            facts += [_shown(item.detail)] if item.detail else []
            lines.append(f"  {_shown(item.path)}" + (f" ({', '.join(facts)})" if facts else ""))
            if item.days:
                lines.append(f"    {'연' if kind == 'tool' else '내려받은'} 기록 {len(item.days):,}번(접속한 곳 {len(item.visitors):,}군데), "
                             f"처음 {min(item.days)}, 마지막 {max(item.days)}" + (f", 보낸 양 합계 {_size(item.sent)}" if item.sent else ""))
        if len(items) > len(shown):
            lines.append(f"  그 밖에 {len(items) - len(shown):,}개")
    danger = [item for item in found if LABELS[item.kind][0] == DANGER]
    if not number:
        lines += ["", "폴더가 비어 있습니다. 폴더 이름이 맞는지 확인하세요."]
    elif all(LABELS[item.kind][0] in (UNSEEN, NOTE) for item in found):
        lines += ["", "읽은 것 가운데 눈에 띄는 것이 없습니다. 다만 이름을 바꾸고 암호까지 건 백업, 그림이나 웹 페이지처럼 이름 붙인 백업은 알아보지 못합니다.",
                  "문서 안의 개인정보는 --documents 를 붙였을 때만 찾습니다. 그림 속의 글자는 그때도 읽지 못합니다."]
    if span:
        lines += ["", f"접속기록은 {span[0]}부터 {span[1]}까지 보았습니다. 그 전과 후는 알 수 없습니다."]
        watched = danger or [item for item in found if LABELS[item.kind][0] == LOOK]
        if watched and not any(item.days or item.kind == "address" or item.kind == "link" and not danger for item in found):
            where = "읽은 줄" if any(item.kind == "records" for item in found) else "거기"
            lines.append(f"{where}에는 {'위험한 것' if danger else '위의 파일'}을 내려받은 기록이 없습니다. 검사한 폴더가 홈페이지의 맨 위 폴더가 아니면 --url-prefix 로 주소를 적어야 찾습니다.")
    elif asked_log:
        lines += ["", "접속기록에서 읽을 수 있는 줄이 없습니다. 접속기록 파일이 맞는지 확인하세요."]
    if any(item.days and item.kind != "tool" for item in danger):
        lines += ["", "위험한 것을 누군가 내려받은 기록이 있습니다. 유출(자료가 밖으로 나간 일)로 보고 templates/sme-ops/INCIDENT_NOTICE.md 의 순서대로 하세요.",
                  "신고 기한은 이 사실을 안 때부터 셉니다. 증거가 되도록 파일과 접속기록을 홈페이지 폴더 밖에 먼저 복사해 둡니다.",
                  "파일 대신 안내 화면이 나갔을 수도 있습니다. 보낸 양이 파일 크기와 비슷한지 홈페이지를 맡은 사람과 확인합니다."]
    if any(item.kind == "plain" for item in found):
        lines += ["", "비밀번호가 적힌 설정 파일은 서버가 남에게 내주지 않게 막습니다. 내려받은 기록이 있거나 남이 열 수 있었으면 그 안의 비밀번호도 바꿉니다. DB와 이 파일을 함께 바꿔야 홈페이지가 멈추지 않습니다."]
    if danger:
        steps = [
            "백업, 옛 사본, 도구는 지우지 말고 바로 홈페이지 폴더 밖으로 옮깁니다. 그대로 두면 누구나 계속 내려받을 수 있습니다. "
            "홈페이지가 지금 쓰는 설정이나 개발용 폴더(예: .env, .git)는 옮기면 홈페이지가 멈출 수 있습니다. 밖에서 열리지 않게 막혀 있는지 홈페이지를 맡은 사람에게 물어봅니다."]
        steps += [] if asked_log else [
            "이미 내려받은 사람이 있는지 봅니다. 접속기록(누가 언제 어느 주소를 열었는지 웹 서버가 적는 파일)을 --access-log 뒤에 적어 다시 실행합니다. 파일을 옮겨도 접속기록은 바뀌지 않습니다. "
            "이미 옮겼으면 옮겨 둔 폴더를 적습니다. 그 안에서도 위치가 같아야 찾습니다(backup/shop.sql 이었으면 옮겨 둔 폴더에서도 backup/shop.sql)."]
        steps += [
            "그 안에 적힌 비밀번호와 키를 모두 바꿉니다. DB 비밀번호는 DB와 홈페이지의 설정 파일을 함께 바꿔야 홈페이지가 멈추지 않습니다.",
            "백업이 저절로 이 폴더에 쌓이고 있으면 저장할 곳을 바꿉니다."]
        lines += ["", "할 일", *(f"{n}. {step}" for n, step in enumerate(steps, 1))]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="홈페이지 폴더에 있으면 안 되는 파일을 찾습니다. 읽기만 하고 아무것도 바꾸지 않습니다.")
    parser.add_argument("folder", metavar="폴더", help="홈페이지 폴더. 예: /var/www/html")
    parser.add_argument("--exclude", nargs="+", action="extend", default=[], metavar="이름", help="보지 않을 것. 폴더 아래의 이름. 예: logs data/cache")
    parser.add_argument("--documents", action="store_true", help="문서(txt, csv, docx, xlsx, pptx, hwpx, odt, ods) 안의 개인정보도 봅니다")
    parser.add_argument("--access-log", nargs="+", action="extend", default=[], metavar="파일",
                        help="웹 서버의 접속기록(누가 언제 어느 주소를 열었는지 적은 파일). 이미 내려받은 사람이 있는지 봅니다")
    parser.add_argument("--url-prefix", default="/", metavar="주소", help="이 폴더가 홈페이지의 맨 위 폴더가 아닐 때, 폴더가 보이는 주소. 예: shop")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("명령을 잘못 썼습니다. 폴더를 맨 앞에 적습니다. 예: python web_folder_check.py /var/www/html --exclude logs", file=sys.stderr)
        raise
    if re.match(r"[A-Za-z]:[/\\]", args.url_prefix):  # Git Bash makes C:/Program Files/Git/shop of /shop
        print("--url-prefix에는 폴더가 아니라 주소를 적습니다. 예: --url-prefix shop\n"
              "Git Bash는 /shop을 폴더 이름으로 바꿉니다. 맨 앞의 /를 빼고 적으세요.", file=sys.stderr)
        return 2
    try:
        found, number = check_folder(args.folder, excluded_paths(args.exclude), args.documents)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    except OSError:
        print(f"폴더를 열 수 없습니다. 이름이 맞는지, 읽을 권한이 있는지 확인하세요: {args.folder}", file=sys.stderr)
        return 2
    logs = [path for name in args.access_log for path in sorted(glob.glob(name)) or [name]]  # Windows leaves the * to the program
    span = add_downloads(found, logs, args.url_prefix)
    print(report(found, number, span, bool(logs)))
    levels = {LABELS[item.kind][0] for item in found}
    return 1 if levels & {DANGER, LOOK} else 2 if UNSEEN in levels or not number or (logs and not span) else 0


if __name__ == "__main__":
    raise SystemExit(main())
