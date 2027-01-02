"""The day after: "a harmful version of a package was published. Do we have it?" (Python 3.11+ stdlib)

What it checks: your lock files (npm, Yarn, pnpm, pip, Poetry, uv, Pipenv) and the packages that are really
installed (node_modules, site-packages), against advisories in the OSV format that you downloaded.

WHY: attackers took over the accounts of well-known open-source packages and published harmful versions
under the real names. They were online for hours only, but whoever installed in that time lost the keys on
that computer. Afterwards every company had to answer one question: is it in one of our projects?

    python lockfile_check.py ADVISORY PROJECT [PROJECT ...]

ADVISORY is one JSON file, or a folder of them. Open https://api.osv.dev/v1/vulns/ followed by the number of
the advisory (MAL-..., GHSA-...) in a browser and save the page as a .json file, or download
https://github.com/ossf/malicious-packages. This tool itself never uses the network and runs no package manager.
A Python environment or a global node_modules outside the project is a PROJECT of its own: name that folder too.

Exit code: 0 = everything was read and nothing was found, 1 = found, 2 = something could not be checked.

Honest limit: it only knows the advisories you give it, and only npm and PyPI. It sees what is there now:
a version that was installed and removed again leaves no trace here, and the harmful program it started may
still run. It does not look into container images, Yarn's zip files or bun.lock. A requirements.txt often names
only what you asked for and not what that brings along: then name the Python environment as well. One full list
of Python packages is taken as enough for everything you name. Run it on every computer that installs: the
developers' and the build server.
"""
from __future__ import annotations

import argparse
import codecs
import itertools
import json
import math
import os
import re
import stat
import sys
import tomllib
from dataclasses import dataclass, field
from typing import Callable, Collection, Iterable, Iterator

# A lock file may come from anybody, so nothing in here may grow without an end
MAX_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 5_000_000
MAX_VERSION = 200
MAX_SHOWN = 50
MAX_PLACES_SHOWN = 5

NPM, PYPI, FILE = "npm", "PyPI", "file"  # FILE: a line of a requirements file that points to another file
Component = tuple[str, str, object]  # ecosystem, name, version as it was written
NPM_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}
NOT_SUPPORTED = {"bun.lock": NPM, "bun.lockb": NPM, "deno.lock": NPM, "conda-lock.yml": PYPI, "pixi.lock": PYPI}
# What a file made by somebody else can cause while it is read. RecursionError: [[[[[[...
BROKEN = (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError)


def show(text: object, limit: int = 120) -> str:
    """File names and versions are somebody else's text: no colour codes, no right-to-left tricks."""
    clean = "".join(c if c.isprintable() else "?" for c in str(text)[:limit + 1])
    return clean if len(clean) <= limit else clean[:limit] + "…"


LONG_PATH = "\\\\?\\"


def full_path(path: str) -> str:
    """Windows refuses paths of more than 260 characters, which pnpm makes, without this prefix."""
    path = os.path.abspath(path)
    return LONG_PATH + path if os.name == "nt" and not path.startswith("\\\\") else path


def _is_link(entry: os.DirEntry[str]) -> bool:
    """A symbolic link, or a Windows junction."""
    info = entry.stat(follow_symlinks=False)
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == 0xA0000003


def walk(top: str, unreadable: list[tuple[str, str]], limit: int = MAX_ENTRIES) -> Iterator[tuple[str, list[str], list[str], list[str]]]:
    """Like os.walk(): (folder, names of folders, of files, of links). Links are never followed. Names that
    the caller removes from the list of folders are skipped."""
    waiting, seen = [top], 0
    while waiting:
        folder = waiting.pop()
        folders: list[str] = []
        files: list[str] = []
        links: list[str] = []
        try:
            with os.scandir(folder) as entries:
                for entry in itertools.islice(entries, limit - seen + 1):
                    seen += 1
                    if _is_link(entry):
                        links.append(entry.name)
                    elif entry.is_dir(follow_symlinks=False):
                        folders.append(entry.name)
                    elif entry.is_file(follow_symlinks=False):  # not a pipe: opening one could wait forever
                        files.append(entry.name)
        except OSError:
            unreadable.append((folder, "폴더를 열 수 없음"))
        if seen > limit:
            unreadable.append((folder, "파일이 너무 많아 여기서 멈춤"))
            return
        yield folder, folders, sorted(files), sorted(links)
        waiting += (os.path.join(folder, name) for name in sorted(folders, reverse=True))


def read_text(path: str, limit: int = MAX_BYTES) -> str:
    with open(path, "rb") as f:
        data = f.read(min(limit, os.fstat(f.fileno()).st_size) + 1)  # read(n) reserves n bytes, also for a tiny file
    if len(data) > limit:
        raise ValueError("파일이 너무 큼")
    # Windows PowerShell writes UTF-16 with `pip freeze > requirements.txt`
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    text = data.decode("utf-16" if utf16 else "utf-8-sig", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")  # npm and pip end a line at a lone \r as well


_DOTTED = re.compile(r"""(?:\.[ \t]*+(?:[\w-]++|"(?>(?:[^"\\\n]|\\.)*)"|'[^'\n]*+')[ \t]*+){50}""")


def load_toml(text: str) -> dict:
    """tomllib needs hours for a name like a.a.a.a... that fills a whole file."""
    if _DOTTED.search(text):
        raise ValueError("형식이 잘못됨")
    return tomllib.loads(text)


# ---- Versions. A key is a tuple that sorts like the version; () sorts before all of them.

_SEMVER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?", re.ASCII)
_PEP440 = re.compile(
    r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    re.ASCII | re.IGNORECASE)
_STAGE = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}


def npm_key(version: str) -> tuple | None:
    """The order of semver.org, section 11. Build metadata does not count."""
    m = _SEMVER.fullmatch(version)
    if not m:
        return None
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m[4].split(".")) if m[4] else ((2,),)
    return int(m[1]), int(m[2]), int(m[3]), parts


def pypi_key(version: str) -> tuple | None:
    """The order of PEP 440. A local label (1.0+cu118) is the same release, built by somebody else."""
    m = _PEP440.fullmatch(version)
    if not m:
        return None
    release = [int(n) for n in m[2].split(".")]
    while release and not release[-1]:
        release.pop()  # 1.0 is the same as 1.0.0
    post = int(m[5] or m[7] or 0) if m[5] or m[6] else -1
    dev = int(m[9] or 0) if m[8] else math.inf
    stage = m[3].lower() if m[3] else "" if m[8] and post < 0 else "z"  # 1.0.dev1 < 1.0a1 < 1.0
    return int(m[1] or 0), tuple(release), (_STAGE.get(stage, stage), int(m[4] or 0)), post, dev


_KEYS: dict[str, Callable[[str], tuple | None]] = {NPM: npm_key, PYPI: pypi_key}


def _key(ecosystem: str, version: str) -> tuple | None:
    return _KEYS[ecosystem](version) if len(version) <= MAX_VERSION else None


def _in_range(ecosystem: str, key: tuple, events: object) -> bool | None:
    """The evaluation that the OSV schema describes. None: this range cannot be compared."""
    points = []
    for event in events if isinstance(events, list) else [None]:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        (kind, version), = event.items()
        # If two events have the same version, the one that says "affected" comes last
        rank = {"fixed": 0, "introduced": 1, "last_affected": 2}.get(kind)
        point = None if rank is None or not isinstance(version, str) else () if version == "0" else _key(ecosystem, version)
        if point is None:
            return None  # also for `limit`, which npm and PyPI do not use
        points.append((point, rank))
    if not any(rank == 1 for _, rank in points):
        return None
    hit = False
    for point, rank in sorted(points):
        if key > point or (key == point and rank < 2):
            hit = rank == 1
    return hit


@dataclass
class Affected:
    """One package in one advisory."""
    ids: str
    versions: list[str]
    ranges: list[dict]

    def includes(self, ecosystem: str, version: object) -> bool | None:
        """None: nobody can tell from this data, which is not the same as "not affected"."""
        if not isinstance(version, str) or not version:
            return None
        if version in self.versions:
            return True
        key = _key(ecosystem, version)
        if key is None:
            return None
        if any(_key(ecosystem, listed) == key for listed in self.versions):
            return True
        # A range of git commits says nothing about versions; the list of versions does
        ranges = [r for r in self.ranges if r.get("type") != "GIT"]
        answers = [_in_range(ecosystem, key, r.get("events")) if r.get("type") in ("SEMVER", "ECOSYSTEM") else None for r in ranges]
        if True in answers:
            return True
        return None if None in answers or not (ranges or self.versions) else False


def package_name(ecosystem: str, name: object) -> str:
    """PyPI treats Shop_Http and shop-http as one package, npm does not."""
    if not isinstance(name, str) or not name:
        raise ValueError("패키지 이름이 없음")
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == PYPI else name


@dataclass
class Advisories:
    packages: dict[tuple[str, str], list[Affected]] = field(default_factory=dict)
    used: int = 0
    other: int = 0  # withdrawn, or about another ecosystem
    unreadable: list[tuple[str, str]] = field(default_factory=list)

    def add(self, record: dict) -> None:
        if record.get("withdrawn"):
            self.other += 1
            return
        names = [record["id"], *(record.get("aliases") or [])]
        entries = record["affected"]
        if not isinstance(record["id"], str) or not isinstance(entries, list) or not entries:
            raise ValueError("OSV 형식이 아님")
        useful = False
        for entry in entries:
            package = entry.get("package") or {}  # without a package it is about git commits
            ecosystem = str(package.get("ecosystem")).partition(":")[0]
            if ecosystem not in _KEYS:
                continue
            versions, ranges = entry.get("versions") or [], entry.get("ranges") or []
            if not all(isinstance(v, str) for v in versions) or not all(isinstance(r, dict) for r in ranges):
                raise ValueError("OSV 형식이 아님")
            affected = Affected(", ".join(show(n, 40) for n in names[:3]), versions, ranges)
            self.packages.setdefault((ecosystem, package_name(ecosystem, package["name"])), []).append(affected)
            useful = True
        self.used += useful
        self.other += not useful


def load_advisories(path: str) -> Advisories:
    """One JSON file, or every .json file below a folder. A file may hold one record, a list, or {"vulns": [...]}."""
    result, top = Advisories(), full_path(path)
    if os.path.isdir(top):
        files: Iterable[str] = (os.path.join(folder, name) for folder, _, names, _ in walk(top, result.unreadable)
                                for name in names if name.lower().endswith(".json"))
    else:
        files = [top]
    for file in files:
        try:
            data = json.loads(read_text(file))
            records = data if isinstance(data, list) else data["vulns"] if "vulns" in data else [data]
            for record in records:
                result.add(record)
        except BROKEN as exc:
            result.unreadable.append((file, _reason(exc)))
    return result


# ---- Lock files. Each reader yields what it finds and raises if it does not understand the file.


def _split(spec: str) -> tuple[str, str]:
    """`@scope/name@1.2.3` to name and version."""
    at = spec.find("@", 1)
    return (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")


def npm_lock(text: str) -> Iterator[Component]:
    lock = json.loads(text)
    if lock.get("lockfileVersion", 1) not in (1, 2, 3) or not lock.keys() & {"lockfileVersion", "packages", "dependencies"}:
        raise ValueError("모르는 형식")
    if lock.get("lockfileVersion", 1) > 1 and "packages" not in lock:
        raise ValueError("모르는 형식")
    for path, entry in lock.get("packages", {}).items():
        if "node_modules/" in path and not entry.get("link"):  # the others are folders of the project itself
            yield NPM, entry.get("name") or path.rpartition("node_modules/")[2], entry.get("version")
    waiting = [lock.get("dependencies", {})]  # version 1, and a copy of the same list in version 2
    while waiting:
        for name, entry in waiting.pop().items():
            version = entry.get("version")
            if isinstance(version, str) and version.startswith("npm:"):  # installed under another name
                name, version = _split(version[4:])
            yield NPM, name, version
            waiting.append(entry.get("dependencies", {}))


def yarn_lock(text: str) -> Iterator[Component]:
    """Yarn 1, and Yarn 2 and later, which writes YAML. Both start an entry without spaces in front."""
    if "yarn lockfile v1" not in text and "__metadata:" not in text:
        raise ValueError("모르는 형식")
    name, version = "", ""
    for line in itertools.chain(text.split("\n"), ["end:"]):
        body = line.strip()
        if not body or body[0] in "#:":  # ":" alone follows a very long name
            continue
        if line[0] != " ":
            if name:
                yield NPM, name, version
            name, wanted = _split(body.removeprefix("? ").strip('":').partition(",")[0].rstrip('"'))
            if wanted.startswith("npm:"):  # Yarn 1: installed under another name. Yarn 2 tells the name below
                name = _split(wanted[4:])[0]
            name, version = "" if name == "__metadata" else name, ""
        elif line[:2] == "  " and line[2] != " ":
            key, _, value = body.partition(" ")
            key, value = key.strip('":'), value.strip().strip('"')
            if key == "version":
                version = value
            elif key == "resolution":  # Yarn 2 and later: the real name
                name = "" if "@workspace:" in value else _split(value)[0]


def pnpm_lock(text: str) -> Iterator[Component]:
    found = re.search(r"^lockfileVersion: *['\"]?(\d{1,3})", text, re.MULTILINE)
    if not found or not 5 <= int(found[1]) <= 9:
        raise ValueError("모르는 형식")
    inside, name, version = False, "", ""
    for line in itertools.chain(text.split("\n"), ["end:"]):
        body = line.strip()
        if not body or body[0] in "#:":
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= 2 and name:
            yield NPM, name, version
            name = ""
        if indent == 0:
            section, _, rest = body.partition(":")
            inside = section in ("packages", "snapshots")
            if inside and rest.strip() not in ("", "{}"):
                raise ValueError("모르는 형식")
        elif inside and indent == 2:
            body = body.removeprefix("? ")
            quoted = body[0] in "'\""
            key = body[1:].partition(body[0])[0] if quoted else body.partition(": ")[0].rstrip(":")
            if int(found[1]) < 9:  # /name@1.2.3, or npm.example.com/name@1.2.3 from another registry
                key = key.partition("/")[2] or key
            key = key.partition("(")[0]  # the rest names the peer dependencies
            if int(found[1]) >= 6:
                name, version = _split(key)
            else:  # /@scope/name/1.2.3_react@17.0.0
                parts = key.split("/")
                size = 2 if key[:1] == "@" else 1
                name, version = "/".join(parts[:size]), "".join(parts[size:size + 1]).partition("_")[0]
        elif inside and indent == 4 and name:  # written down when the package came from git or a web address
            key, _, value = body.partition(": ")
            if key == "name":
                name = value.strip("'\"")
            elif key == "version":
                version = value.strip("'\"")
        elif inside and not name:
            raise ValueError("모르는 형식")


def requirements(text: str) -> Iterator[Component]:
    # As pip does it: a \ at the end of a comment does not continue the line
    text = "\n".join("" if line.lstrip().startswith("#") else line for line in text.splitlines())
    for line in text.replace("\\\n", " ").split("\n"):
        line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        line = re.sub(r"^(?:-e|--editable)[\s=]+", "", line)
        other = re.match(r"(?:-r|--requirement|-c|--constraint)[\s=]*(.+)", line)
        egg = re.search(r"#egg=([A-Za-z0-9._-]+)", line)
        named = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\]\s*)?(.*)", line)
        if other:
            yield FILE, other[1], None
        elif egg:
            yield PYPI, egg[1], None
        elif not line or line.startswith("-"):
            continue
        elif named and named[2].startswith("@"):  # name @ https://...
            yield PYPI, named[1], None
        elif not named or named[2][:1] in (":", "/", "\\", "+") or line.lower().endswith((".whl", ".zip", ".gz", ".tgz", ".bz2", ".xz")):
            yield FILE, line, None
        else:
            rules = re.split(r"\s--", named[2].partition(";")[0], maxsplit=1)[0]
            pin = re.fullmatch(r"={2,3}\s*([^\s,*]+)", rules.strip(" ()"))
            yield PYPI, named[1], pin and pin[1]


def toml_lock(text: str) -> Iterator[Component]:
    """poetry.lock, uv.lock and pdm.lock say `package`, pylock.toml says `packages`."""
    lock = load_toml(text)
    for package in lock["package"] if "package" in lock else lock["packages"]:
        yield PYPI, package["name"], package.get("version")


def pipfile_lock(text: str) -> Iterator[Component]:
    lock = json.loads(text)
    del lock["_meta"]  # KeyError: this is something else
    for packages in lock.values():
        for name, entry in packages.items():
            yield PYPI, name, entry.get("version", "").removeprefix("==")


LOCKS: dict[str, Callable[[str], Iterator[Component]]] = {
    "package-lock.json": npm_lock, "npm-shrinkwrap.json": npm_lock, "yarn.lock": yarn_lock, "pnpm-lock.yaml": pnpm_lock,
    "poetry.lock": toml_lock, "uv.lock": toml_lock, "pdm.lock": toml_lock, "pylock.toml": toml_lock, "pipfile.lock": pipfile_lock,
}


def _lock_reader(path: str) -> Callable[[str], Iterator[Component]] | None:
    folder, name = os.path.split(path.lower())
    if name.endswith(".txt") and ("requirements" in name or "constraints" in name or os.path.basename(folder) == "requirements"):
        return requirements
    return toml_lock if re.fullmatch(r"pylock\.[^.]+\.toml", name) else LOCKS.get(name)


# ---- Installed packages


def node_package(text: str) -> Iterator[Component]:
    package = json.loads(text)
    yield NPM, package["name"], package.get("version")


def python_package(text: str) -> Iterator[Component]:
    head: dict[str, str] = {}
    for line in text.split("\n"):
        if not line.strip():
            break
        key, _, value = line.partition(":")
        head.setdefault(key.lower(), value.strip())
    yield PYPI, head["name"], head.get("version")


def _in_node_modules(folder: str) -> bool:
    """node_modules/name or node_modules/@scope/name"""
    parent = os.path.dirname(folder)
    if os.path.basename(parent).startswith("@"):
        parent = os.path.dirname(parent)
    return os.path.basename(parent) == "node_modules"


def _installed_reader(path: str) -> Callable[[str], Iterator[Component]] | None:
    folder, name = os.path.split(path)
    if name == "package.json" and _in_node_modules(folder):
        return node_package
    if name.endswith(".egg-info") or (name, os.path.splitext(folder)[1]) in (("METADATA", ".dist-info"), ("PKG-INFO", ".egg-info")):
        return python_package
    return None


@dataclass
class Hit:
    ids: dict[str, None] = field(default_factory=dict)
    installed: dict[str, None] = field(default_factory=dict)
    locked: dict[str, None] = field(default_factory=dict)


@dataclass
class Result:
    locks: int = 0
    installed: int = 0
    found: dict[tuple[str, str, str], Hit] = field(default_factory=dict)
    unclear: dict[str, None] = field(default_factory=dict)  # a dict keeps the order and no doubles
    python_list: bool = False  # a full list of Python packages was read: a lock file or an environment
    partial: list[str] = field(default_factory=list)  # files that may leave out what their packages bring along


def _reason(exc: BaseException) -> str:
    return str(exc) if type(exc) is ValueError else "읽을 수 없음" if isinstance(exc, OSError) else "형식이 잘못됨"


def _real(path: str) -> str:
    """Where a path ends when all links are followed, in a form that can be compared."""
    return os.path.normcase(full_path(os.path.realpath(path)))


def _has_lock(folder: str, top: str, locked: Collection[str]) -> bool:
    """In this folder or above it, as in a workspace with one lock file for all its packages."""
    while folder not in locked:
        if folder == top:
            return False
        folder = os.path.dirname(folder)
    return True


def _needs_packages(path: str) -> bool:
    package = json.loads(read_text(path))
    return any(package.get(kind) for kind in ("dependencies", "devDependencies", "optionalDependencies"))


def _names_python_packages(path: str) -> bool:
    data = load_toml(read_text(path))  # pyproject.toml or Pipfile
    return bool(data.get("project", {}).get("dependencies") or data.get("tool", {}).get("poetry", {}).get("dependencies") or data.get("packages"))


def scan(project: str, advisories: Advisories, result: Result) -> None:
    """Look at every lock file and installed package below a folder."""
    top = full_path(project)
    real_top = _real(top)
    unreadable: list[tuple[str, str]] = []
    locked: set[str] = set()  # folders with a lock file for npm
    done: set[str] = set()  # lock files that were read
    wanted: list[tuple[str, str, str]] = []  # file, what it points to, where that is
    asked = {ecosystem for ecosystem, _ in advisories.packages}  # a gap in the other one does not matter

    def place(path: str) -> str:
        return show(os.path.normpath(os.path.join(project, os.path.relpath(path, top))).replace("\\", "/"), 300)

    def inside(path: str) -> bool:
        return (path + os.sep).startswith(real_top.rstrip(os.sep) + os.sep)

    def check(path: str, component: Component, installed: bool) -> None:
        ecosystem, name, version = component
        if ecosystem == FILE:
            if PYPI in asked:
                wanted.append((path, name, _real(os.path.join(os.path.dirname(path), name))))
            return
        for affected in advisories.packages.get((ecosystem, package_name(ecosystem, name)), ()):
            answer = affected.includes(ecosystem, version)
            if answer:
                hit = result.found.setdefault((ecosystem, show(name), show(version)), Hit())
                hit.ids[affected.ids] = None
                (hit.installed if installed else hit.locked)[place(path)] = None
            elif answer is None:
                known = show(version) if version else "(정확한 버전이 적혀 있지 않음)"
                result.unclear[f"{place(path)}: {show(name)} {known}. 알림 {affected.ids} 에 해당하는지 비교할 수 없습니다."] = None

    for folder, folders, files, links in walk(top, unreadable):
        if ".git" in folders:
            folders.remove(".git")
        if not NPM_LOCKS.isdisjoint(files):
            locked.add(folder)
        for name in files:
            path = os.path.join(folder, name)
            installed = _installed_reader(path)
            # Lock files inside an installed package belong to its authors. No installer uses them here
            packed = f"{os.sep}node_modules{os.sep}" in path or f"{os.sep}site-packages{os.sep}" in path
            reader = installed or (None if packed else _lock_reader(path))
            try:
                if reader:
                    text, component = read_text(path), None
                    for component in reader(text):
                        check(path, component, installed is not None)
                    if reader in (toml_lock, pipfile_lock) or name == "METADATA":
                        result.python_list = True
                    elif reader is requirements and component and PYPI in asked and not re.search(r"--hash=|autogenerated by", text):
                        result.partial.append(place(path))
                    if installed:
                        result.installed += 1
                    else:
                        result.locks += 1
                        done.add(_real(path))
                elif packed:
                    continue
                elif NOT_SUPPORTED.get(name.lower()) in asked:
                    raise ValueError("이 도구가 모르는 잠금 파일")
                elif name in ("pyproject.toml", "Pipfile") and PYPI in asked and _names_python_packages(path):
                    result.partial.append(place(path))
                elif name == "package.json" and NPM in asked and not _has_lock(folder, top, locked) and _needs_packages(path):
                    raise ValueError("잠금 파일이 없어 어떤 버전이 설치되는지 모름")
            except BROKEN as exc:
                unreadable.append((path, _reason(exc)))
        for name in links:
            path = os.path.join(folder, name)
            target = _real(path)
            if _lock_reader(path) or (os.path.isdir(target) and not inside(target)):
                wanted.append((path, target, target))
    for path, name, target in wanted:
        # A folder inside the project was walked through anyway
        if target not in done and not (os.path.isdir(target) and inside(target)):
            unreadable.append((path, f"이 파일이나 링크가 가리키는 곳은 보지 않음: {show(name.removeprefix(LONG_PATH), 300)}"))
    for path, reason in unreadable:
        result.unclear[f"{place(path)}: {reason}"] = None


_ADVICE = """이렇게 하세요.
 1. 알림을 읽고 악성 버전인지, 고치면 되는 약점인지 확인하세요. 번호가 MAL- 로 시작하면 악성 버전입니다.
 2. 악성 버전이 '실제로 설치됨'이면 그 컴퓨터의 네트워크를 먼저 끊으세요. 패키지를 지우는 것으로는 부족합니다.
    그 컴퓨터에 있던 키와 비밀번호는 깨끗한 다른 컴퓨터에서 모두 바꿔야 합니다.
 3. '잠금 파일에만 있음'이어도 그 파일로 설치한 다른 PC나 배포 서버가 있을 수 있습니다. 거기서도 이 도구를 실행하세요.
 4. 자세한 순서: templates/supply-chain/README.md 의 "악성 버전을 설치했다면\""""


def _places(places: Collection[str]) -> str:
    more = f" 외 {len(places) - MAX_PLACES_SHOWN}곳" if len(places) > MAX_PLACES_SHOWN else ""
    return ", ".join(itertools.islice(places, MAX_PLACES_SHOWN)) + more


def _print(lines: Collection[str]) -> None:
    for line in itertools.islice(lines, MAX_SHOWN):
        print(line)
    if len(lines) > MAX_SHOWN:
        print(f"... 모두 {len(lines)}건입니다.")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="악성 버전이 나온 패키지가 우리 프로젝트에 있는지 찾습니다. 인터넷을 쓰지 않습니다.")
    ap.add_argument("advisory", metavar="알림", help="osv.dev 에서 받은 JSON 파일, 또는 그런 파일이 든 폴더")
    ap.add_argument("projects", nargs="+", metavar="프로젝트", help="찾아볼 폴더. 여러 개를 적을 수 있습니다.")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("알림 파일과 프로젝트 폴더를 차례로 적으세요. 예) python lockfile_check.py MAL-2026-1.json 프로젝트폴더", file=sys.stderr)
        raise
    missing = [path for path in args.projects if not os.path.isdir(full_path(path))]
    if missing:
        print(f"확인하지 못했습니다. 폴더가 없습니다: {show(missing[0], 300)}", file=sys.stderr)
        return 2
    advisories = load_advisories(args.advisory)
    result = Result()
    for path, reason in advisories.unreadable:
        result.unclear[f"알림 {show(path.removeprefix(LONG_PATH), 300)}: {reason}"] = None
    if not advisories.packages:
        _print([f"[확인 못함] {line}" for line in result.unclear])
        print("확인하지 못했습니다. npm 이나 PyPI 패키지에 대한 알림(OSV 형식의 .json)이 없습니다. 압축 파일이면 먼저 푸세요.", file=sys.stderr)
        return 2
    for project in args.projects:
        scan(project, advisories, result)
    for file in result.partial if not result.python_list else ():
        result.unclear[f"{file}: 여기 적힌 패키지가 함께 설치하는 다른 패키지는 이 파일에 없을 수 있습니다. "
                       "Python 환경 폴더(예: .venv)도 프로젝트로 함께 적으세요."] = None

    found = []
    for (ecosystem, name, version), hit in sorted(result.found.items()):
        state = f"실제로 설치됨. 위치: {_places(hit.installed)}" if hit.installed else "잠금 파일에만 있음"
        locked = f" 잠금 파일: {_places(hit.locked)}" if hit.locked else ""
        found.append(f"[발견] {ecosystem} {name} {version}: {state}.{locked}\n       알림: {_places(hit.ids)}")
    _print(found)
    _print([f"[확인 못함] {line}" for line in result.unclear])
    other = f" 취소됐거나 다른 생태계의 알림 {advisories.other}건은 쓰지 않았습니다." if advisories.other else ""
    print(f"알림 {advisories.used}건으로 잠금 파일 {result.locks}개와 설치된 패키지 {result.installed}개를 봤습니다.{other}")
    if found:
        print(_ADVICE)
        return 1
    if result.unclear or not result.locks + result.installed:
        reason = "'확인 못함'을 직접 확인하세요." if result.unclear else "잠금 파일도 설치된 패키지도 없습니다. 폴더를 확인하세요."
        print(f"통과가 아닙니다. {reason}", file=sys.stderr)
        return 2
    print("이 알림에 적힌 버전은 없습니다. 전에 설치했다가 지운 것은 알 수 없습니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
