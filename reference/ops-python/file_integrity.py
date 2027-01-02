"""Notice added, changed and deleted files of a web server (Python 3.11+ stdlib only).

What it checks: `baseline` writes down the SHA-256, size and mode of every file below --root and seals
the list with a key. `check` compares the folder with that list. It also reports links that point out of
the folder and, in every --upload folder, files that a web server could run and pictures with PHP, ASP or JSP
code inside.

Why: in many incidents a web shell, a changed payment page or forgotten code stayed on a server for
months, because nobody compared the files with those that had been installed.

How to run: make the baseline right after a clean installation (and after every later one), check daily.
The key has at least 32 bytes and comes only from the environment variable INTEGRITY_KEY. Make it once:

    python -c "import secrets; print(secrets.token_hex(32))"
    python file_integrity.py baseline --root /var/www/html --out /mnt/safe/site.json --exclude logs uploads
    python file_integrity.py check --root /var/www/html --baseline /mnt/safe/site.json --upload uploads

--exclude and --upload take names below --root. --upload also takes a full path, and it looks into an
excluded folder too. For a wanted link out of the folder (often "storage") use --exclude storage --upload
storage, otherwise it is reported every day. Run both commands on the same machine, because Windows and Linux
name the modes of a file differently. Exit code 0: no difference. 1: somebody has to look. 2: could not check.

Honest limit: malware that lives only in memory, in the database or in the operating system is not seen.
An attacker with administrator rights on the same machine can change this program too, therefore run it
from another machine or a read-only mount and keep the baseline and the key elsewhere. A baseline of an
infected server calls the infection normal. In an excluded folder nothing is compared, and in an upload
folder only the names and the contents described above are judged, not a server setting like .htaccess. Code
in the middle of a PDF or zip file and the hidden streams that a Windows disk can attach to a file are not seen.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import BinaryIO, Collection, Iterable, Iterator, Optional, Sequence

# Names that common web servers run, also in the middle (photo.php.jpg: some servers look at every
# extension) and with dots or spaces behind them (Windows drops those).
_RUNNABLE_RX = re.compile(
    r"\.(?:php\d*|phtml|pht|phar|jspx?|aspx?|ashx|asmx|asa|shtml|cgi|pl|py|sh|exe|war)(?![a-z0-9])", re.IGNORECASE
)
# Almost every photo contains the two bytes "<%" or "<?" by chance, so readable characters have to follow: 16,
# or fewer up to the closing tag. Colour tables are readable too ("<?=@?>@@?A"), so "<?" also needs a variable,
# a comment or a call behind it.
_CODE_RX = re.compile(
    rb"<(?:\?php|%(?=[\t\n\r -~]{16}|[\t\n\r -~]{3,15}%>)"
    rb"|\?(?=[\t\n\r -~]{16}|[\t\n\r -~]{3,15}\?>)=?\s*@?(?:[$`]|/[/*]|[a-z_]+\s*[($\"'`]))",
    re.IGNORECASE,
)
_PICTURE_NAMES = (
    ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".gif", ".webp", ".bmp", ".ico", ".svg", ".tif", ".tiff", ".heic", ".heif", ".avif",
)
_PICTURE_STARTS = (b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF")
_CHUNK = 1024 * 1024

Finding = tuple[str, str]  # (key of LABELS, path)
LABELS = {
    "runnable": "업로드 폴더에 서버가 실행할 수 있는 파일",
    "hidden_code": "업로드 폴더에 프로그램 코드가 숨어 있는 파일",
    "upload_link": "업로드 폴더에 있는 링크(다른 곳으로 이어짐)",
    "outside_link": "검사 폴더 밖으로 이어지는 링크",
    "unreadable": "읽을 수 없는 파일이나 폴더",
    "added": "새로 생긴 파일",
    "changed": "내용이 바뀐 파일",
    "mode": "권한만 바뀐 파일",
    "deleted": "없어진 파일",
}


def _is_link(st: os.stat_result) -> bool:
    """True for a symbolic link and for a Windows junction (tag 0xA0000003), which looks like a folder."""
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) == 0xA0000003


def _open_file(path: str) -> BinaryIO:
    """Open a regular file. Follow no link, and do not wait forever at a named pipe."""
    extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fh = open(path, "rb", opener=lambda name, flags: os.open(name, flags | extra))
    if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
        fh.close()
        raise OSError("not a regular file")
    return fh


def walk(top: str, exclude: Collection[str] = ()) -> Iterator[tuple[str, Optional[os.stat_result]]]:
    """Yield (path below `top`, os.lstat result) for everything except folders. Follows no link.

    The second value is None for a file or folder that could not be read.
    """
    folders = [""]
    while folders:
        folder = folders.pop()
        try:
            names = os.listdir(os.path.join(top, folder))
        except OSError:
            if not folder:
                raise
            yield folder, None
            continue
        for name in sorted(names):
            path = f"{folder}/{name}" if folder else name
            if path in exclude:
                continue
            try:
                if os.name == "nt" and name.endswith((".", " ")):
                    raise OSError("Windows would open the file or folder without the dot or blank instead")
                st = os.lstat(os.path.join(top, path))
            except OSError:
                yield path, None
                continue
            if stat.S_ISDIR(st.st_mode) and not _is_link(st):
                folders.append(path)
            else:
                yield path, st


def scan(root: str, exclude: Collection[str] = ()) -> tuple[dict[str, dict], list[Finding]]:
    """Return ({path: properties}, [unreadable files and links that point out of `root`])."""
    files: dict[str, dict] = {}
    findings: list[Finding] = []
    real_root = os.path.realpath(root)
    for path, st in walk(root, exclude):
        full = os.path.join(root, path)
        if st is None:
            findings.append(("unreadable", path))
            continue
        try:
            if _is_link(st):
                files[path] = {"link": os.readlink(full)}
                if not Path(os.path.realpath(full)).is_relative_to(real_root):
                    findings.append(("outside_link", path))
                continue
            with _open_file(full) as fh:
                st = os.fstat(fh.fileno())
                digest = hashlib.file_digest(fh, "sha256").hexdigest()
            files[path] = {"sha256": digest, "size": st.st_size, "mode": f"{stat.S_IMODE(st.st_mode):04o}"}
        except OSError:
            findings.append(("unreadable", path))
    return files, findings


def compare(old: dict[str, dict], new: dict[str, dict]) -> list[Finding]:
    """Name every path that is not the same in both lists."""
    findings = []
    for path in sorted(old.keys() | new.keys()):
        if path not in old:
            findings.append(("added", path))
        elif path not in new:
            findings.append(("deleted", path))
        elif old[path] != new[path]:
            only_mode = {**old[path], "mode": ""} == {**new[path], "mode": ""}
            findings.append(("mode" if only_mode else "changed", path))
    return findings


def can_run(name: str) -> bool:
    """True if a web server could run a file with this name."""
    return bool(_RUNNABLE_RX.search(name))


def hides_code(name: str, fh: BinaryIO) -> bool:
    """True if a picture contains program code, or if any other file starts with it."""
    chunk = fh.read(_CHUNK)
    if not (name.lower().endswith(_PICTURE_NAMES) or chunk.startswith(_PICTURE_STARTS)):
        return bool(_CODE_RX.match(chunk.lstrip(b"\xef\xbb\xbf\t\n\r ") + b" " * 16))
    tail = b""
    while chunk:  # all of it, because "copy /b photo.jpg+shell.php" puts the code at the end
        tail += chunk
        if _CODE_RX.search(tail):
            return True
        tail, chunk = tail[-256:], fh.read(_CHUNK)
    return bool(_CODE_RX.search(tail + b" " * 16))  # the spaces make up for a tag in the last bytes


def check_upload(folder: str) -> list[Finding]:
    """Look for programs in a folder that only pictures and documents should get into."""
    findings = []
    for path, st in walk(folder):
        name = path.rpartition("/")[2]
        try:
            if can_run(name):
                findings.append(("runnable", path))
            elif st is None:
                findings.append(("unreadable", path))
            elif _is_link(st):
                findings.append(("upload_link", path))
            else:
                with _open_file(os.path.join(folder, path)) as fh:
                    if hides_code(name, fh):
                        findings.append(("hidden_code", path))
        except OSError:
            findings.append(("unreadable", path))
    return findings


def excluded_paths(names: Iterable[str]) -> list[str]:
    """Bring --exclude names into the form that walk() uses. ValueError for anything not below the root."""
    paths = {os.path.normpath(name).replace(os.sep, "/") for name in names}
    if any(re.match(r"\.{1,2}(?:/|$)|/|[A-Za-z]:", path) for path in paths):
        raise ValueError("--exclude에는 검사할 폴더 아래의 이름만 쓸 수 있습니다. 예: --exclude logs")
    return sorted(paths)


def _is_covered(path: str, places: Collection[str]) -> bool:
    """True if `path` or a folder above it is one of `places`."""
    parts = path.split("/")
    return any("/".join(parts[:end]) in places for end in range(1, len(parts) + 1))


def _seal(body: dict, key: bytes) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hmac.new(key, b"file-integrity-v1:" + canonical, hashlib.sha256).hexdigest()


def make_baseline(root: str, key: bytes, exclude: Iterable[str] = ()) -> dict:
    """List all files below `root` and seal the list. ValueError if the list would have a gap."""
    places = excluded_paths(exclude)
    files, findings = scan(root, places)
    unreadable = [path for kind, path in findings if kind == "unreadable"]
    if unreadable:
        examples = ", ".join(map(repr, unreadable[:5]))
        raise ValueError(
            f"읽을 수 없는 파일이나 폴더가 {len(unreadable)}개 있어 기준을 만들지 않았습니다: {examples}. "
            "읽을 수 있는 계정으로 실행하거나 --exclude로 빼세요."
        )
    if not files:
        raise ValueError("폴더에 파일이 하나도 없습니다. 폴더 이름을 확인하세요.")
    created = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    body = {"created": created, "exclude": places, "files": files}
    return {**body, "hmac": _seal(body, key)}


def read_baseline(raw: bytes, key: bytes) -> dict:
    """Return the baseline if its seal is right. ValueError if it was changed or the key is another one."""
    try:
        baseline = json.loads(raw)
        seal = baseline.pop("hmac")
        if hmac.compare_digest(seal, _seal(baseline, key)):
            return baseline
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        pass
    raise ValueError("기준 파일이 바뀌었거나 깨졌거나 키가 다릅니다. 이 기준은 믿을 수 없습니다.")


def check(root: str, baseline: dict, exclude: Iterable[str] = (), uploads: Iterable[str] = ()) -> list[Finding]:
    """Compare `root` with a baseline from read_baseline(). An empty list means: nothing to look at."""
    places = {*baseline["exclude"], *excluded_paths(exclude)}
    uploads = [(folder, os.path.join(root, folder)) for folder in uploads]
    for folder, full in uploads:
        if not os.path.isdir(full):
            raise ValueError(f"업로드 폴더가 없습니다: {folder!r}. 검사할 폴더 아래의 이름이나 전체 경로를 쓰세요.")
    files, findings = scan(root, places)
    unseen = places | {path for kind, path in findings if kind == "unreadable"}
    findings += compare({p: entry for p, entry in baseline["files"].items() if not _is_covered(p, unseen)}, files)
    for folder, full in uploads:
        findings += [(kind, f"{folder.rstrip('/' + os.sep)}/{path}") for kind, path in check_upload(full)]
    return list(dict.fromkeys(findings))  # an unreadable upload was found twice


def _read_key() -> bytes:
    key = os.fsencode(os.environ.get("INTEGRITY_KEY", ""))
    if len(key) < 32:
        raise ValueError(
            "환경 변수 INTEGRITY_KEY가 없거나 32바이트보다 짧습니다. 키는 이렇게 만듭니다: "
            'python -c "import secrets; print(secrets.token_hex(32))"'
        )
    return key


def _run_baseline(root: str, out: str, exclude: Sequence[str]) -> int:
    key = _read_key()
    if Path(os.path.realpath(out)).is_relative_to(os.path.realpath(root)):
        raise ValueError("기준 파일은 검사할 폴더 밖에 저장하세요. 웹 폴더 안에 두면 누구나 내려받을 수 있습니다.")
    if os.path.lexists(out):
        raise ValueError(f"이미 있는 파일은 덮어쓰지 않습니다: {out!r}. 새 이름을 쓰세요.")
    baseline = make_baseline(root, key, exclude)
    with open(out, "xb") as fh:
        fh.write(json.dumps(baseline, indent=1, sort_keys=True).encode("ascii"))
    print(f"기준을 저장했습니다. 파일 {len(baseline['files'])}개: {out!r}")
    if baseline["exclude"]:
        print(f"주의: 다음은 기준에 넣지 않았습니다: {', '.join(map(repr, baseline['exclude']))}")
    print("기준 파일과 키는 웹 서버가 아닌 곳에 보관하세요.")
    print("이미 의심스러운 서버라면 이 기준을 쓰지 마세요. 나쁜 파일도 정상으로 적혀 있습니다.")
    return 0


def _run_check(root: str, baseline_path: str, exclude: Sequence[str], uploads: Sequence[str]) -> int:
    key = _read_key()
    with open(baseline_path, "rb") as fh:
        baseline = read_baseline(fh.read(), key)
    findings = check(root, baseline, exclude, uploads)
    created = datetime.datetime.fromisoformat(baseline["created"]).astimezone()
    print(f"기준을 만든 때: {created:%Y-%m-%d %H:%M}, 파일 {len(baseline['files'])}개")
    skipped = sorted({*baseline["exclude"], *excluded_paths(exclude)})
    if skipped:
        print(f"주의: 다음은 비교하지 않았습니다: {', '.join(map(repr, skipped))}")
    if uploads:
        print(f"업로드 폴더 검사: {', '.join(map(repr, uploads))}")
    else:
        print("주의: 업로드 폴더는 따로 검사하지 않았습니다(--upload).")
    for kind, label in LABELS.items():
        paths = [path for found, path in findings if found == kind]
        if paths:
            print(f"[{label}] {len(paths)}개")
            for path in paths:
                print(f"  {path!r}")  # repr: a name with line breaks must not look like our own text
    if not findings:
        print("결과: 기준과 다른 점이 없습니다.")
        return 0
    print(f"결과: 확인할 것이 {len(findings)}건 있습니다.")
    print("직접 바꾼 것이 아니면 파일을 지우지 말고, 먼저 사본과 서버 기록을 보관하세요.")
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="웹 서버의 파일이 생기거나 바뀌거나 없어졌는지 확인합니다.")
    commands = ap.add_subparsers(dest="command", required=True)
    base = commands.add_parser("baseline", help="지금 있는 파일을 기준으로 저장합니다.")
    base.add_argument("--out", required=True, metavar="FILE", help="기준 파일을 새로 만들 곳(검사할 폴더 밖)")
    chk = commands.add_parser("check", help="지금 있는 파일을 기준과 비교합니다.")
    chk.add_argument("--baseline", required=True, metavar="FILE", help="저장해 둔 기준 파일")
    chk.add_argument("--upload", nargs="+", action="extend", default=[], metavar="DIR", help="고객이 파일을 올리는 폴더")
    for command in (base, chk):
        command.add_argument("--root", required=True, metavar="DIR", help="검사할 웹 폴더")
        command.add_argument("--exclude", nargs="+", action="extend", default=[], metavar="NAME", help="늘 바뀌어서 뺄 폴더")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("명령을 잘못 썼습니다. 사용법은 -h를 붙여 보세요.", file=sys.stderr)
        return int(exc.code or 0)
    try:
        if args.command == "baseline":
            return _run_baseline(args.root, args.out, args.exclude)
        return _run_check(args.root, args.baseline, args.exclude, args.upload)
    except ValueError as exc:
        print(f"검사하지 못했습니다. {exc}", file=sys.stderr)
    except OSError as exc:
        print(f"검사하지 못했습니다. 파일이나 폴더를 읽거나 쓸 수 없습니다. ({exc})", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
