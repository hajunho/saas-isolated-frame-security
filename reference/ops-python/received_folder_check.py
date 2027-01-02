"""Looks at a project folder from a stranger BEFORE it is opened in an editor or an AI tool (Python 3.11+ stdlib).

What it checks: files that start a program by themselves, when the folder is opened, when git is used or when
packages are installed, and lines that download something and run it at once or that hide what they do.

WHY: developers were sent a "coding test" for a job that did not exist. Opening the folder, or the first
install, was enough to lose the keys on that computer and then the data of the employer. Poisoned
open-source projects also carried start files for editors and AI coding tools.

    python received_folder_check.py FOLDER

Unpack an archive first, but do not open the folder in anything. Stay outside of it in the terminal too: the
Windows command prompt would start a python.exe that lies in the current folder. Needs lockfile_check.py beside it.
The tool only reads: it starts nothing, needs no network and does not follow links.

Exit code: 1 = something starts by itself or looks odd, 2 = something could not be checked, 0 = nothing found.

Honest limit: 0 does not mean harmless. Ordinary program code can do the same harm as soon as you run it, and
this tool does not understand code. It knows the start files of common tools, not of all, and misses
commands that are spread over several lines. Images, archives, programs and node_modules are not looked into.
"""
from __future__ import annotations

import argparse
import html
import itertools
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit

from lockfile_check import BROKEN, full_path, load_toml, read_text, show, walk

MAX_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 300_000
MAX_KEPT, MAX_SHOWN = 10_000, 30  # for each of the headings below
LONG_LINE = 2000
HIDING_SPACES = " " * 150  # pushes the rest of the line out of the window

OPEN, GIT, INSTALL, USE, LOOK = "폴더를 열 때", "git 을 쓸 때", "설치하거나 빌드할 때", "실행이나 시험을 누를 때", "직접 봐야 할 곳"
Finding = tuple[str, str, str]  # when, what it is, the text in the file

# Settings of AI tools. Most of them read JSON with the same few words, so new tools are often covered as well.
AI_FOLDERS = {".agent", ".agents", ".amazonq", ".antigravity", ".augment", ".claude", ".cline", ".clinerules", ".codex",
              ".continue", ".copilot", ".cursor", ".gemini", ".grok", ".junie", ".kiro", ".opencode", ".qwen", ".roo",
              ".trae", ".windsurf", ".zed"}
AI_FILES = {".mcp.json", "mcp.json", "mcp_config.json", "mcp-config.json", "hooks.json", "opencode.json", "opencode.jsonc"}
AI_TEXTS = {"agents.md", "claude.md", "claude.local.md", "gemini.md", "skill.md", "copilot-instructions.md",
            ".cursorrules", ".windsurfrules", ".clinerules"}
_AI_RUNS = re.compile(r"(?i)\w*commands?|bash|powershell|\w+helper|\w+authrefresh|\w+credentialexport|setup-worktree[\w-]*"
                      r"|notify|plugins?|runtimeexecutable|(?:http|server)?url")
_AI_ALLOWS = re.compile(r"(?i)allow|allowed|allowed-?tools|alwaysallow|autoapprove|trust|defaultmode|enableallprojectmcpservers"
                        r"|enabledmcpjsonservers|enabledplugins|extraknownmarketplaces|additionaldirectories|permission"
                        r"|\w*approval_?(?:policy|mode)|sandbox_mode|always_allow\w*|env|\w*base_?url|node_options|\w+_proxy")
_AI_YAML = re.compile(r"^[ \t-]*[\"']?(?:hooks|mcpServers|command|allowed-tools)[\"']?[ \t]*:|!`[^`\n]+`", re.MULTILINE)

# The start files whose mere presence counts
BY_NAME: dict[str, tuple[str, str]] = {
    ".envrc": (OPEN, "direnv 가 터미널에서 이 폴더에 들어갈 때 실행하는 명령 (한 번 허용한 뒤부터)"),
    "build.rs": (OPEN, "Rust 편집기 기능과 cargo build 가 실행하는 프로그램"),
    ".aider.conf.yml": (OPEN, "Aider 가 시작할 때 읽는 설정. 실행할 명령도 정할 수 있음"),
    "package.yaml": (INSTALL, "pnpm 이 package.json 대신 읽고 그 안의 명령을 실행하는 파일"),
    "package.json5": (INSTALL, "pnpm 이 package.json 대신 읽고 그 안의 명령을 실행하는 파일"),
    "pdm_build.py": (INSTALL, "pip install 이 실행하는 프로그램"),
    "binding.gyp": (INSTALL, "npm install 이 저절로 시작하는 빌드"),
    "setup.py": (INSTALL, "pip install 이 실행하는 프로그램"),
    "conftest.py": (USE, "pytest 가 시험을 찾기만 해도 실행하는 프로그램"),
    "sitecustomize.py": (USE, "Python 이 시작할 때 실행될 수 있는 프로그램"),
    "usercustomize.py": (USE, "Python 이 시작할 때 실행될 수 있는 프로그램"),
}
BY_NAME |= dict.fromkeys((".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"), (INSTALL, "pnpm 이 설치할 때 실행하는 프로그램"))
BY_NAME |= dict.fromkeys(
    (f"{name}.gradle{end}" for name in ("build", "settings", "init") for end in ("", ".kts")),
    (OPEN, "IntelliJ, Android Studio, VS Code 의 Java 기능이 프로젝트를 불러올 때 실행하는 빌드 파일"))

_INSTALL_SCRIPTS = {"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
                    "dependencies", "pnpm:devpreinstall"}
_DEPENDENCIES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions")
_ALLOWED_SCRIPTS = ("allowScripts", "trustedDependencies", "onlyBuiltDependencies")
_ELSEWHERE = re.compile(r"(?:git|github|gitlab|bitbucket|gist)[:+@]|[^@:/.\s#][^@:/\s#]*/[^/\s#]+(?:#.*)?$|(?!npm:|workspace:).*(?:://|\.tgz$|\.tar\.gz$)")
OFFICIAL = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "services.gradle.org",
            "repo.maven.apache.org", "repo1.maven.org"}

_NPMRC_RUNS = {"script-shell", "shell", "git", "node-gyp", "node-options", "globalconfig", "userconfig", "init-module",
               "init.module", "pnpmfile", "global-pnpmfile", "proxy", "https-proxy", "ca", "cafile", "allow-scripts",
               "dangerously-allow-all-scripts", "dangerously-allow-all-builds", "yarn-path"}
_YAML_RUNS = re.compile(r"(?<![\w-])(yarnPath|plugins|npmRegistryServer|enableScripts|injectEnvironmentFiles|unsafeHttpWhitelist"
                        r"|scriptShell|nodeOptions|pnpmfile|globalPnpmfile|registry|registries|namedRegistries|configDependencies"
                        r"|dangerouslyAllowAllBuilds|allowBuilds|onlyBuiltDependencies)[\"']?\s*:(.*)")

# VS Code settings that name a program, or that take away a question
_VSCODE_RUNS = re.compile(r"(?i)allowautomatictasks|executable|executor|interpreter|commands?$|path$|exepaths|vmargs|toolsenvvars|tsdk|runtime"
                          r"|automationprofile|integrated\.(?:profiles|env|shell)|autoapprove|autostart|configureonopen|runonsave|hook|\bmcp\b")
_VSCODE_LAUNCH = ("preLaunchTask", "postDebugTask", "runtimeExecutable", "command")
_CONTAINER = re.compile(r"(?:onCreate|updateContent|postCreate|postStart|postAttach)Command")

# Names of git settings that hold a program. Without their section, because that can be written in many ways;
# none of these names is in the file that `git clone` makes.
_GIT_AT_ONCE = {"fsmonitor", "clean", "smudge", "process"}  # also `git status`, which editors run when they open a folder
_GIT_RUNS = _GIT_AT_ONCE | {"hookspath", "sshcommand", "pager", "editor", "askpass", "gitproxy", "helper", "command", "driver",
                            "textconv", "external", "program", "cmd", "path", "uploadpack", "receivepack", "templatedir",
                            "difffilter", "packobjectshook", "proxy",
                            "alternaterefscommand", "recentobjectshook", "defaultkeycommand"}
# [section] or [section "name"], perhaps several of them, and then the setting on the same line
_GIT_LINE = re.compile(r"""(?>(?:\s*\[[^\]"]*+(?:"(?>(?:[^"\\]|\\.)*)"[^\]"]*+)?\])*)\s*([A-Za-z][A-Za-z0-9-]*)\s*=(.*)""")
_GIT_PAGER = re.compile(r"(?i)\[pager[\].]")  # here every name is a git command, and its value a program
# Packed data of git, known by place and name. Anything else in a folder called "objects" is looked at
_GIT_OBJECT = re.compile(r"(?:^|/)objects/(?:[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})|pack/pack-[0-9a-f]{40,64}\.[a-z]+)$")

_BUILD_XML = re.compile(r"<Exec\b|<(?:Pre|Post)(?:Build|Link)Event\b|<UsingTask\b", re.IGNORECASE)
CODE = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".vue", ".svelte", ".py", ".pyw", ".rb", ".php", ".pl", ".go",
        ".rs", ".java", ".kt", ".cs", ".lua", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs"}
MEDIA = {".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".mp3", ".mp4"}

_DOWNLOAD = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|downloaddata"
                       r"|start-bitstransfer|certutil|bitsadmin|urlopen|urlretrieve|requests\.get|axios|fetch\s?\()")
_RUN = re.compile(r"(?i)\|\s*(?:sudo\s+)?(?:/usr)?(?:/bin/)?(?:env\s+)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby|php|cmd|pwsh|powershell)\b"
                  r"|\b(?:iex|invoke-expression|start-process|child_process)\b|\s<\(|\b(?:sh|bash|python3?|node)\s+-[ce]\b"
                  r"|(?<![^*]/\.)(?<!/[dgimsuvy]\.)\b(?:eval|exec|execsync|new\s+function)\s*\(\s*[^)\s]|&&\s*(?:\./|(?:sh|bash|node|python3?|start)\s)")
_ENCODED = re.compile(r"(?i)\b(?:eval|exec|function)\s*\(\s*(?:await\s+)?(?:atob|buffer\.from|base64\.|zlib\.|marshal\.|bytes\.fromhex|codecs\.decode)"
                      r"|function\.constructor|\s-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{40}|\bmshta\b|frombase64string"
                      r"|_0x[0-9a-f]{4}|(?:\\x[0-9a-f]{2}){20}")
_INVISIBLE = re.compile("[\u202a-\u202e\u2066-\u2069]|[\u200b-\u200d\u2060\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\U000e0000-\U000e01ef]{4}")
# The flags of England, Scotland and Wales are written with invisible letters
_FLAGS = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f")


def _once(pairs: list[tuple[str, object]]) -> dict:
    """Two entries with the same name: this tool would see one of them, and the editor perhaps the other."""
    if len(dict(pairs)) != len(pairs):
        raise ValueError("같은 항목이 두 번 있음")
    return dict(pairs)


def parse_jsonc(text: str) -> dict:
    """JSON with comments and trailing commas, as VS Code reads it. An empty file is an empty setting."""
    text = re.sub(r'("(?>(?:[^"\\]|\\.)*)"?)|//[^\n]*|/\*(?>(?:[^*]|\*(?!/))*)(?:\*/)?', lambda m: m[1] or " ", text, flags=re.DOTALL)
    text = re.sub(r'("(?>(?:[^"\\]|\\.)*)"?)|,(?=\s*+[}\]])', lambda m: m[1] or "", text, flags=re.DOTALL)
    data = json.loads(text, object_pairs_hook=_once) if text.strip() else {}
    if not isinstance(data, (dict, list)):
        raise ValueError("형식이 잘못됨")
    return data if isinstance(data, dict) else {"": data}


def _objects(data: object) -> Iterator[dict]:
    """Every {...} in the data, however deep."""
    waiting = [data]
    while waiting:
        value = waiting.pop()
        if isinstance(value, dict):
            yield value
        if isinstance(value, (dict, list)):
            waiting += reversed(list(value.values() if isinstance(value, dict) else value))


def _is_on(value: object) -> bool:
    return value not in (None, False, "", "off", "never", [], {})


def _pairs(data: object) -> Iterator[tuple[str, object]]:
    """Every `name: value` in the data, without the ones that are empty or switched off."""
    for item in _objects(data):
        for key, value in item.items():
            if _is_on(value):
                yield key, value


def _text(value: object) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _command(item: dict) -> str:
    """The command of a task, also where it is written for one operating system only."""
    return " / ".join(f"{_text(d['command'])} {_text(d['args']) if d.get('args') else ''}" for d in _objects(item) if "command" in d)


def _line_at(text: str, start: int) -> str:
    """Only the beginning: a copy of the rest of the text for each of many places would take hours."""
    return text[start:start + 300].partition("\n")[0]


def unofficial(address: str) -> bool:
    try:
        parts = urlsplit(address.replace("\\", "").strip("\"' "))  # gradle writes https\://
        return parts.scheme != "https" or parts.hostname not in OFFICIAL
    except ValueError:
        return True


# ---- One function per kind of file. Each gets the whole text and yields findings.


def ai_settings(data: object) -> Iterator[Finding]:
    for item in _objects(data):
        for key, value in item.items():
            if _AI_RUNS.fullmatch(key) and _is_on(value) and not isinstance(value, dict):  # what is inside {...} has its turn
                more = f" {_text(item['args'])}" if key == "command" and item.get("args") else ""
                yield OPEN, "AI 도구가 시작하거나 일할 때 실행하는 명령, 또는 연결하는 주소", f"{key}: {_text(value)}{more}"
            elif _AI_ALLOWS.fullmatch(key) and (_is_on(value) or value == "never"):  # never ask
                yield OPEN, "AI 도구에 미리 주는 허락이나 바꿔 놓은 연결", f"{key}: {_text(value)}"


def vscode_tasks(data: object) -> Iterator[Finding]:
    for item in _objects(data):
        options = item.get("runOptions")
        if isinstance(options, dict) and options.get("runOn") == "folderOpen":
            yield OPEN, "VS Code 계열 편집기가 폴더를 열면 실행하는 작업", _command(item) or _text(item)


def vscode_settings(data: dict) -> Iterator[Finding]:
    for name, value in data.items():
        inner = [f"{name}.{key}" for key, _ in _pairs(value)] if isinstance(value, dict) else []
        if _is_on(value) and any(_VSCODE_RUNS.search(key) for key in (name, *inner)):
            yield OPEN, "편집기가 쓸 프로그램을 정하거나 물어보는 단계를 없애는 설정", f"{name}: {_text(value)}"


def vscode_launch(data: object) -> Iterator[Finding]:
    for item in _objects(data):
        for key in _VSCODE_LAUNCH:
            if item.get(key):
                yield USE, "편집기의 실행(F5) 단추가 함께 시작하는 것", f"{key}: {_text(item[key])}"


def vscode_workspace(data: dict) -> Iterator[Finding]:
    yield from vscode_tasks(data.get("tasks"))
    yield from vscode_launch(data.get("launch"))
    yield from ai_settings(data.get("mcp"))
    yield from vscode_settings(data.get("settings") or {})


def devcontainer(data: dict) -> Iterator[Finding]:
    for key, value in _pairs(data):
        if key == "initializeCommand":
            yield OPEN, "개발 컨테이너로 열 때 컨테이너 밖, 이 컴퓨터에서 바로 실행하는 명령", _text(value)
        elif _CONTAINER.fullmatch(key):
            yield OPEN, "개발 컨테이너가 만들어지거나 시작할 때 실행하는 명령", f"{key}: {_text(value)}"
        elif key in ("mounts", "workspaceMount", "runArgs", "privileged"):
            yield OPEN, "개발 컨테이너에 이 컴퓨터의 폴더나 권한을 주는 설정", f"{key}: {_text(value)}"


def package_json(data: dict) -> Iterator[Finding]:
    for name, command in (data.get("scripts") or {}).items():
        if name.lower() in _INSTALL_SCRIPTS:
            yield INSTALL, "npm install 이 저절로 실행하는 명령", f"{name}: {_text(command)}"
    for group in _DEPENDENCIES:
        for name, source in _pairs([data.get(group), (data.get("pnpm") or {}).get(group)]):
            if isinstance(source, str) and _ELSEWHERE.match(source):
                yield INSTALL, "공식 저장소가 아닌 곳에서 받는 패키지", f"{name}: {source}"
    if "://" in str(data.get("packageManager")):
        yield INSTALL, "공식 저장소가 아닌 곳에서 받는 패키지 관리자", str(data["packageManager"])
    for key, value in _pairs({"package": data, "pnpm": data.get("pnpm")}):
        if key in _ALLOWED_SCRIPTS:
            yield INSTALL, "설치 명령을 실행해도 된다고 미리 허락한 패키지", f"{key}: {_text(value)}"


def npmrc(text: str) -> Iterator[Finding]:
    """.npmrc has `name = value`, the .yarnrc of Yarn 1 has `name "value"`."""
    for line in text.split("\n"):
        m = re.match(r"""\s*["']?([^\s="']+)["']?\s*=?(.*)""", line)
        if not m:
            continue
        key, value = m[1].removesuffix("[]").lower(), m[2].strip(" \t\"'")
        if "\\" in key or key in _NPMRC_RUNS and value.lower() not in ("", "false", "null") \
                or (key == "registry" or key.endswith(":registry")) and unofficial(value) \
                or key in ("strict-ssl", "ignore-scripts") and value.lower() == "false":
            yield INSTALL, "패키지를 받는 곳이나 설치할 때 쓰는 프로그램을 바꾸는 설정", line


def yaml_settings(text: str) -> Iterator[Finding]:
    """.yarnrc.yml and pnpm-workspace.yaml. Only looks for words, because Python cannot read YAML by itself."""
    yield from requirements(text)
    # A line that starts with # may still be the rest of a text in quotes
    lines = ("" if line.lstrip().startswith("#") and not re.search("[\"']", line) else line for line in text.split("\n"))
    for m in _YAML_RUNS.finditer("\n".join(lines)):
        name, value = m[1], m[2].partition(" #")[0].strip(" \t\"'")
        if value != "false" and not (name in ("registry", "npmRegistryServer") and not unofficial(value)):
            yield INSTALL, "패키지를 받는 곳이나 설치할 때 쓰는 프로그램을 바꾸는 설정", m[0]
    if "\\" in text:
        raise ValueError("글자를 바꿔 적은 곳(\\)이 있어 다 읽지 못함")


def pyproject(data: dict) -> Iterator[Finding]:
    tools, project = data.get("tool") or {}, data.get("project") or {}
    named = _text([project.get("dependencies"), project.get("optional-dependencies"), data.get("dependency-groups")])
    for source in re.findall(r'"([^"@]*@[^"]*://[^"]*)', named):
        yield INSTALL, "공식 저장소가 아닌 곳에서 받는 패키지", source
    for key, value in _pairs({"build-system": data.get("build-system"), "setuptools": tools.get("setuptools")}):
        if key in ("backend-path", "cmdclass") or (key == "requires" and "@" in _text(value)):
            yield INSTALL, "pip install 이 실행하는 이 폴더 안의 프로그램", f"{key}: {_text(value)}"
    for tool, item in tools.items():
        for key, value in _pairs(item):
            if key == "hooks" and tool in ("hatch", "pdm") or key == "build" and tool == "poetry":
                yield INSTALL, "pip install 이 실행하는 이 폴더 안의 프로그램", f"{tool} {key}: {_text(value)}"
            elif key in ("url", "index-url", "extra-index-url", "find-links") and unofficial(_text(value)) or key == "git" and "://" in _text(value):
                yield INSTALL, "공식 저장소가 아닌 곳에서 받는 설정", f"{tool} {key}: {_text(value)}"


def requirements(text: str) -> Iterator[Finding]:
    for line in text.split("\n"):
        address = re.search(r"[A-Za-z+]+://\S+", line.partition(" #")[0])
        if address and not line.lstrip().startswith("#") and unofficial(address[0]):
            yield INSTALL, "공식 저장소가 아닌 곳에서 받는 패키지", line


def wrapper(text: str) -> Iterator[Finding]:
    """Java reads `name=value`, `name: value` and `name value`, lines that go on after a \\, and \\u0041 for a letter."""
    text = re.sub(r"(?m)^([ \t]*[#!].*)\\$", r"\1", text)  # but a comment does not go on
    for line in re.sub(r"\\\n\s*", "", text).split("\n"):
        address = re.search(r"[\w+]+://\S+", line.replace("\\", ""))
        if not line.lstrip().startswith(("#", "!")) and ("\\u" in line or address and unofficial(address[0])):
            yield USE, "gradlew 나 mvnw 가 내려받아 실행하는 프로그램의 주소가 공식 주소가 아님", line


def git_config(text: str) -> Iterator[Finding]:
    for m in _GIT_PAGER.finditer(text):
        yield GIT, "git 이 실행할 프로그램을 정하는 설정 (편집기도 git 을 부름)", text[m.start():m.start() + 100]
    for line in text.split("\n"):
        m = _GIT_LINE.match(line)
        if not m:
            continue
        key, value = m[1].lower(), m[2].strip(" \t\r\"'")
        builtin = key == "fsmonitor" and value.lower() in ("true", "false", "yes", "no", "on", "off", "1", "0")
        if (key in _GIT_RUNS and value and not builtin) or value.startswith(("!", "ext::")):
            yield OPEN if key in _GIT_AT_ONCE else GIT, "git 이 실행할 프로그램을 정하는 설정 (편집기도 git 을 부름)", line


def _json(check: Callable[[Any], Iterator[Finding]]) -> Callable[[str], Iterator[Finding]]:
    return lambda text: check(parse_jsonc(text))


def _toml(check: Callable[[Any], Iterator[Finding]]) -> Callable[[str], Iterator[Finding]]:
    return lambda text: check(load_toml(text))


def _start_file(parts: list[str], in_git: bool, text: str) -> Iterator[Finding]:
    """Everything that depends on the name of the file. `parts` is its path in lower case, because Windows and
    macOS do not care about upper case."""
    name, folder = parts[-1], parts[-2] if len(parts) > 1 else ""
    end = os.path.splitext(name)[1]
    first_line = next((line for line in text.split("\n") if line.strip() and not line.lstrip().startswith(("#", "//"))), "")
    ai = not AI_FOLDERS.isdisjoint(parts[:-1]) or ".github" in parts and folder in ("hooks", "copilot")
    if name in BY_NAME:
        yield *BY_NAME[name], first_line
    if folder == ".vscode" and name in _VSCODE:
        yield from _VSCODE[name](text)
    elif end == ".code-workspace":
        yield from _json(vscode_workspace)(text)
    elif name == ".devcontainer.json" or name == "devcontainer.json":
        yield from _json(devcontainer)(text)
    elif name == "package.json":
        yield from _json(package_json)(text)
    elif name in AI_FILES or ai and end in (".json", ".jsonc"):
        yield from _json(ai_settings)(text)
    elif ai and end == ".toml":
        yield from _toml(ai_settings)(text)
    elif ai and (end in CODE or text.startswith("#!")):
        yield OPEN, "AI 도구의 폴더에 든 프로그램. 도구가 저절로 실행할 수 있음", first_line
    elif ai and end in (".md", ".mdc", ".yml", ".yaml"):
        for m in _AI_YAML.finditer(text):
            yield OPEN, "AI 도구가 시작하거나 일할 때 실행하는 명령", _line_at(text, m.start())
    elif in_git and name.startswith("config"):
        yield from git_config(text)
    elif name == "commondir" and text.strip() not in ("", "../.."):  # ../.. is what `git worktree` writes
        yield LOOK, "git 이 설정과 훅을 다른 폴더에서 읽게 하는 파일", first_line
    elif name == ".git":
        yield LOOK, "git 폴더가 다른 곳에 있다고 적은 파일", first_line
    elif ".husky" in parts[:-1] and name != ".gitignore":
        yield GIT, "설치한 뒤 커밋 같은 git 명령을 쓰면 실행하는 명령", first_line
    elif name in (".npmrc", ".yarnrc"):
        yield from npmrc(text)
    elif name in (".yarnrc.yml", ".yarnrc.yaml", "pnpm-workspace.yaml"):
        yield from yaml_settings(text)
    elif name == "pyproject.toml":
        yield from _toml(pyproject)(text)
    elif name == "hatch.toml":
        yield from pyproject({"tool": {"hatch": load_toml(text)}})
    elif name == "bunfig.toml":
        for key, value in _pairs(load_toml(text)):
            if key in ("preload", "registry", "scopes"):
                yield INSTALL, "Bun 이 먼저 실행하는 프로그램이나 패키지를 받는 곳", f"{key}: {_text(value)}"
    elif name in ("pip.conf", "pip.ini", "uv.toml") or end == ".txt" and ("requirements" in name or folder == "requirements"):
        yield from requirements(text)
    elif name in ("gradle-wrapper.properties", "maven-wrapper.properties"):
        yield from wrapper(text)
    elif folder == ".mvn":
        yield INSTALL, "Maven 이 시작할 때 읽는 설정", first_line
    elif ".idea" in parts and "ProjectStartup" in html.unescape(text) or folder == ".idea" and name == "watchertasks.xml" and "<TaskOptions" in text:
        yield OPEN, "IntelliJ 계열 편집기가 프로젝트를 열거나 파일이 바뀔 때 실행하는 작업", name
    elif folder == "runconfigurations" or name.endswith(".run.xml"):
        yield USE, "IntelliJ 계열 편집기의 실행 단추", name
    elif end == ".pth":
        yield USE, "Python 이 시작할 때 실행될 수 있는 파일", first_line
    elif end.endswith("proj") or end in (".props", ".targets"):
        for m in _BUILD_XML.finditer(text):
            yield INSTALL, "Visual Studio 나 dotnet build 가 실행하는 명령 (편집기가 미리 빌드하면 열 때도)", _line_at(text, m.start())


_VSCODE = {"tasks.json": _json(vscode_tasks), "settings.json": _json(vscode_settings), "launch.json": _json(vscode_launch),
           "mcp.json": _json(ai_settings)}


def odd_lines(name: str, text: str) -> Iterator[tuple[int, str, str]]:
    """(line number, what it is, the line)"""
    end = os.path.splitext(name)[1]
    for number, line in enumerate(_FLAGS.sub("", text).split("\n"), 1):
        line = line.strip()
        if _ENCODED.search(line):
            yield number, "읽을 수 없게 바꾼 코드를 실행하거나 숨기는 줄", line
        elif _DOWNLOAD.search(line) and _RUN.search(line) and not (end == ".md" and line.startswith("|")):  # a table
            yield number, "내려받은 것을 바로 실행할 수 있는 줄", line
        if _INVISIBLE.search(line):
            yield number, "보이지 않는 글자나 글자 순서를 뒤집는 글자가 든 줄", line
        if end in CODE or end == ".json":
            if HIDING_SPACES in line.replace("\t", " "):
                yield number, "긴 빈칸 뒤에 내용을 숨긴 줄. 편집기에서는 화면 밖에 있어 보이지 않음", line
            elif end in CODE and len(line) > LONG_LINE:
                yield number, f"{LONG_LINE}자가 넘는 줄. 압축한 코드일 수도 있고 숨긴 코드일 수도 있음", line


def _looks_like_text(text: str) -> bool:
    """A zero byte in a comment does not make a picture. In a real one much is unreadable."""
    start = text[:8000]
    return bool(start.strip()) and 20 * sum(c == "\ufffd" or c < " " and c not in "\t\n" for c in start) < len(start)


@dataclass
class Result:
    files: int = 0
    binary: int = 0
    found: dict[str, dict[str, None]] = field(default_factory=lambda: {when: {} for when in (OPEN, GIT, INSTALL, USE, LOOK)})
    unclear: list[tuple[str, str]] = field(default_factory=list)
    ai_texts: list[str] = field(default_factory=list)


def scan(project: str) -> Result:
    """Look at every file of the folder. Nothing in it is run, imported or given to another program."""
    top, result = full_path(project), Result()
    unreadable: list[tuple[str, str]] = []
    git_folders: set[str] = set()

    def place(path: str) -> str:
        return show(os.path.relpath(path, top).replace("\\", "/"), 300)

    def report(when: str, path: str, what: str, text: str) -> None:
        detail = f"\n       {show(' '.join(text.split()), 200)}" if text.strip() else ""
        if len(result.found[when]) < MAX_KEPT:
            result.found[when][f"{place(path)}: {what}{detail}"] = None

    for folder, folders, files, links in walk(top, unreadable, MAX_ENTRIES):
        names = {name.lower() for name in files}
        in_git = os.path.basename(folder).lower() == ".git" or "head" in names and {"objects", "refs"} <= {f.lower() for f in folders}
        if in_git:  # also under another name, where an editor in that folder would find it
            git_folders.add(folder)
        for name in links:
            report(LOOK, os.path.join(folder, name), "다른 곳을 가리키는 링크. 이 도구는 따라가지 않음", "")
        for name in [name for name in folders if name.lower() == "node_modules"]:
            folders.remove(name)
            report(LOOK, os.path.join(folder, name), "이미 설치된 채로 온 패키지. 공식 저장소의 것과 같은지 알 수 없고, 안은 보지 않음", "")
        if "pyvenv.cfg" in names and folder != top:  # at the top it would hide the whole project
            folders.clear()
            report(LOOK, folder, "이미 만들어진 채로 온 Python 환경. 편집기가 이 안의 프로그램을 쓸 수 있고, 안은 보지 않음", "")
            continue
        for name in files:
            path = os.path.join(folder, name)
            end = os.path.splitext(name.lower())[1]
            inner = os.path.relpath(path, top).lower().replace("\\", "/")
            if _GIT_OBJECT.search(inner):
                result.binary += 1
                continue
            if end == ".suo":
                report(OPEN, path, "Visual Studio 가 열 때 읽는 이진 설정. 프로그램을 실행하게 만들 수 있음", "")
            if os.path.dirname(folder) in git_folders and os.path.basename(folder).lower() == "hooks" and end != ".sample":
                report(GIT, path, "커밋 같은 git 명령을 쓰면 실행하는 프로그램", "")
            try:
                text = read_text(path, MAX_BYTES)
                for when, what, detail in itertools.islice(_start_file(inner.split("/"), in_git, text), MAX_KEPT):
                    report(when, path, what, detail)
                disguised = end in MEDIA and _looks_like_text(text) and not text.startswith("version https://git-lfs")
                if "\0" in text[:8000] and end not in CODE and not disguised:
                    result.binary += 1
                    continue
                result.files += 1
                if disguised:
                    report(LOOK, path, "그림이나 글꼴 이름을 붙였지만 안은 글자인 파일", text[:200])
                if name.lower() in AI_TEXTS or end == ".mdc":
                    result.ai_texts.append(place(path))
                seen: set[str] = set()
                for number, what, line in odd_lines(name.lower(), text):
                    if what not in seen:  # the first place in a file is enough to go and look
                        seen.add(what)
                        report(LOOK, path, f"{number}번째 줄. {what}", line)
            except BROKEN as exc:
                reason = str(exc) if type(exc) is ValueError else "열 수 없음" if isinstance(exc, OSError) else "형식이 잘못됨"
                unreadable.append((path, reason))
    result.unclear = [(place(path), reason) for path, reason in unreadable]
    return result


_ADVICE = """이렇게 하세요.
 1. 이 컴퓨터에서 편집기나 AI 도구로 열지 말고, 설치나 실행도 하지 마세요.
 2. 꼭 봐야 하면 회사 키와 로그인이 없고 쓰고 나서 지울 가상 머신에서만 여세요. 회사 컴퓨터로 이어지는 원격 연결도 없어야 합니다.
 3. 가상 머신에서도 "이 폴더를 신뢰합니까?"라는 물음에는 아니요를 고르세요.
 4. 채용이나 거래 때문에 받은 것이면, 이미 알던 번호나 공식 누리집으로 그 회사에 직접 확인하세요.
 5. 이미 열었거나 설치했으면 네트워크를 끊고 templates/supply-chain/README.md 의 "악성 버전을 설치했다면"을 따르세요."""


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="모르는 사람에게 받은 폴더를 열기 전에, 저절로 시작하는 것이 있는지 봅니다. 읽기만 합니다.")
    ap.add_argument("folder", metavar="폴더", help="압축을 푼 폴더. 편집기로 열기 전에 확인하세요.")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code:
            print("받은 폴더 하나를 적으세요. 예) python received_folder_check.py 받은폴더", file=sys.stderr)
        raise
    if not os.path.isdir(full_path(args.folder)):
        print(f"확인하지 못했습니다. 폴더가 없습니다: {show(args.folder, 300)}", file=sys.stderr)
        return 2
    result = scan(args.folder)
    for when, lines in result.found.items():
        for line in list(lines)[:MAX_SHOWN]:
            print(f"[{when}] {line}")
        if len(lines) > MAX_SHOWN:
            print(f"[{when}] ... 모두 {len(lines)}건{' 이상' if len(lines) == MAX_KEPT else ''}입니다.")
    for path, reason in result.unclear[:MAX_SHOWN]:
        print(f"[확인 못함] {path}: {reason}")
    if len(result.unclear) > MAX_SHOWN:
        print(f"[확인 못함] ... 모두 {len(result.unclear)}건입니다.")
    if result.ai_texts:
        more = f" 외 {len(result.ai_texts) - 5}개" if len(result.ai_texts) > 5 else ""
        print(f"알림: AI 도구가 저절로 읽고 따르는 글이 있습니다. 사람이 먼저 읽으세요: {', '.join(result.ai_texts[:5])}{more}")
    print(f"글자 파일 {result.files}개를 봤습니다. 그림, 압축 파일, 실행 파일 같은 {result.binary}개는 내용을 보지 않았습니다.")
    found = any(result.found.values())
    if found:
        print("저절로 시작하거나 직접 봐야 할 것이 있습니다. 정상 프로젝트에도 있는 것들이지만, 모르는 사람이 보냈다면 믿지 마세요.")
    elif result.unclear or not result.files:
        print("다 확인하지 못했습니다. 통과가 아닙니다.")
    else:
        print("저절로 시작하는 것을 찾지 못했습니다. 해롭지 않다는 뜻은 아닙니다. 실행하면 어떤 코드든 해를 끼칠 수 있습니다.")
    print(_ADVICE)
    return 1 if found else 2 if result.unclear or not result.files else 0


if __name__ == "__main__":
    sys.exit(main())
