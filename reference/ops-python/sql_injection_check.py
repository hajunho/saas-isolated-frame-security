"""Finds database queries that are glued together from text (CWE-89), in the languages small shops use.

WHY: the most common cause in the published fines is one search box, cart page or password form whose input
became part of the query. A firewall in front of the site did not help where it was off or bypassed.

    python sql_injection_check.py src/ [more files or folders]

It looks at
- Python: f-strings, `+`, `%` and `.format()` (through the syntax tree),
- JavaScript, TypeScript, Java, JSP, Kotlin, C#, PHP and classic ASP: text joined with a variable,
- mapper files: MyBatis `${x}` (also in Java annotations) and iBATIS `$x$` (safe are `#{x}` and `#x#`).

Right way: the driver gets the values separately, for example `execute("... WHERE id = %s", (id,))`,
`query("... WHERE id = $1", [id])` or a PreparedStatement. A column name or a sort order cannot be sent like
that. Take it from a fixed list in your code and write `sql-ok: <reason>` in a comment on the reported line or
alone on the line above it.

Honest limit: it reads the text of the code, it does not follow data. It misses queries that are put together
over several statements (`sb.append("... ID = "); sb.append(id)`), search engines and document databases. Of stored
procedures it only finds a call with a value glued on, and only if the name of the procedure has a _. What happens
inside of the procedure it cannot see. Lower-case text without `where`, `=` or other signs of SQL counts as English.
In a folder it passes over other file types, *.min.js and the folders in SKIP_DIRS. Folders that are links are not
followed, but named as not checked. "Nothing found" does not mean "safe".
"""
from __future__ import annotations

import argparse
import ast
import os
import re
import stat
import sys
import warnings
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {"node_modules", ".git", "build", "dist", "target", "vendor", "__pycache__", ".venv", "venv"}
MAX_BYTES = 2_000_000
LANGUAGE = {
    ".py": "python", ".xml": "xml", ".php": "php", ".phtml": "php", ".inc": "php", ".asp": "vb", ".vb": "vb",
    ".kt": "kotlin", ".kts": "kotlin", ".cs": "csharp", ".java": "java", ".jsp": "java",
    **{ext: "js" for ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")},
}

OUT = "\uffff"  # stands in a text for a value from outside. Unicode promises that this is no letter
_STATEMENT = re.compile(r"\binsert\s+into\b|\bdelete\s+from\b|\b(?:replace|merge)\s+into\b", re.I)
_PAIRS = [(re.compile(rf"\b{a}\b", re.I), re.compile(rf"\b{b}\b", re.I)) for a, b in (("select", "from"), ("update", "set"))]
# English sentences ("Select a file from ...") have none of these
_SQL_LOOK = re.compile(r"[*=(,]|\bwhere\b|\bvalues\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b")
# A condition or a sort order that gets its value from outside: " AND name = '" + x
_CONDITION = re.compile(r"""\b(?:where|and|or|set|having)\s+[\w.`"\[\]()]+\s*(?:=|<>|!=|<=?|>=?|\b(?:not\s+)?(?:like|in)\b)\s*(?:\(\s*)?\\?['"]?%?\uffff"""
                        r"|\b(?:order|group)\s+by\s+(?:[\w.]+\s*,\s*)*\uffff", re.I)
# A stored procedure with values glued on: "exec usp_login '" + id
_CALL = re.compile(r"(?:^|;|\bnocount\s+on\b|\bbegin\b)[ \t{?='\"]{0,99}(?:exec(?:ute)?|call)\s+(?:[\w\[\]]+\.)*\[?\w{0,60}_\w{0,60}\]?\s*N?(?:['\"(@\d][^;]{0,2000})?\uffff", re.I | re.M)
_ALLOWED = re.compile(r"sql-ok:\s*\w")
_COMMENT_LINE = re.compile(r"\s*(?:#|//|\{?/\*|\*|'|<!--|<%--)")


def _has_statement(text: str) -> bool:
    return bool(_STATEMENT.search(text)) or any((m := a.search(text)) and b.search(text, m.end()) for a, b in _PAIRS)


def _is_glued(text: str, has_sql: bool) -> bool:
    return OUT in text and bool(_has_statement(text) and _SQL_LOOK.search(text) or has_sql and _CONDITION.search(text) or _CALL.search(text))


def _python_text(node: ast.AST) -> str | None:
    """The text that is put together here, with OUT for every value. None: this is no text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else OUT for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _python_text(node.left), _python_text(node.right)
        return None if left is None and right is None else (OUT if left is None else left) + (OUT if right is None else right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left = _python_text(node.left)
        return left and re.sub(r"%(?:\(\w*\))?[-\d.]*[a-z]", OUT, left) + OUT
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        left = _python_text(node.func.value)
        return left and re.sub(r"\{[^{}]*\}", OUT, left) + OUT
    return None


def _scan_python(text: str) -> Iterator[tuple[int, str]]:
    has_sql = _has_statement(text)
    with warnings.catch_warnings():  # remarks about the style of the checked file are not our subject
        warnings.simplefilter("ignore")
        todo: list[ast.AST] = [ast.parse(text)]
    while todo:
        node = todo.pop()
        if _is_glued(_python_text(node) or "", has_sql):
            yield node.lineno, "변수를 이어 붙인 SQL"
            continue
        while isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):  # the front of a + b + c is done with this text
            todo.append(node.right)
            node = node.left
        todo.extend(ast.iter_child_nodes(node))


# One pattern per language for everything that can hide a quote: comments, strings, and in PHP the page around the code
_COMMENT = r"//[^\n]*|/\*.*?\*/"
_LETTER = r"'(?:\\.|[^'\\\n])'"
_REGEX = r"(?:(?<=[(,=:\[!&|?{};])|(?<=[(,=:\[!&|?{};] )|(?<=return ))/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n]){0,200}\]|[^/\\\[\n]){1,500}/"
_TOKENS = {
    "js": re.compile(_COMMENT + "|" + _REGEX + r"|(?<!\\)(?:\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)", re.S),
    "java": re.compile(_COMMENT + "|" + _LETTER + r'|""".*?"""|(?<!\\)"(?:\\.|[^"\\\n])*"', re.S),
    "csharp": re.compile(_COMMENT + "|" + _LETTER + r'|(?:(?<=@)|(?<=@\$))"(?:""|[^"])*"|""".*?"""|(?<!\\)"(?:\\.|[^"\\\n])*"', re.S),
    "php": re.compile(r"(?:\A|\?>).*?(?:<\?(?:php|=)?|\Z)|(?://|\#)(?:(?!\?>)[^\n])*|/\*.*?\*/"
                      r"|<<<[ \t]*(?P<q>[\"']?)(?P<end>\w+)(?P=q)\r?\n(?:(?!<<<[ \t]*[\"']?\w).)*?\n[ \t]*(?P=end)\b|(?<!\\)(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')", re.S),
    "vb": re.compile(r"'[^\n]*|\"(?:\"\"|[^\"\n])*\""),
}
_TOKENS["kotlin"] = _TOKENS["java"]
# What the language itself replaces with a value inside a string
_HOLE = {
    "js": r"(?<!\\)\$\{[^}]*\}?", "java": r"\$\{[^}]*\}?", "kotlin": r"(?<!\\)\$(?:\{[^}]*\}?|[^\W\d]\w*)",
    "php": r"(?<!\\)(?:\{\$[^}]*\}?|\$\{[^}]*\}?|\$[^\W\d]\w*(?:->\w+|\[[^\]]*\]?)?)",
    "csharp": r"(?<!\{)(?:\{\{)*\{(?!\{)[^}]*\}?",
}
_HOLE["vb"] = _HOLE["csharp"]
_JOIN = {"php": r"\.", "vb": "[&+]"}
_GAP = {"vb": r"(?>(?:\s|_\s*\n)*)"}  # line breaks and comments between two joined texts
_NOT_A_TAG = re.compile(r"\b(?:return|await|yield|case|default|else|throw|typeof|void|in|of|new|delete|do)$")
_FORMAT_CALL = re.compile(r"(?:\bString\s*\.\s*format|\bstring\s*\.\s*Format|\bsprintf)\s*\(\s*$")


def _with_holes(language: str, token: str, before: str) -> str:
    """The text of one string, with OUT for every variable inside it."""
    if language == "js":
        # A tag such as sql`...` sends the values separately, String.raw only joins them
        tagged = re.search(r"[\w$](?:<[^<>`]*>)?$", before) and not _NOT_A_TAG.search(before) and not before.endswith("String.raw")
        active = token[0] == "`" and not tagged
    elif language == "php":
        active = token[0] == '"' or bool(re.match(r"<<<[ \t]*[^ \t']", token))
    elif language in ("csharp", "vb"):
        active = before.endswith(("$", "$@", "@$"))
    else:
        active = True
    return (re.sub(_HOLE[language], OUT, token) if active else token).strip("\"'`")


def _scan_text(text: str, language: str) -> Iterator[tuple[int, str]]:
    if not text:
        return  # an empty file: the PHP pattern would match nothing
    end = text.rfind("*/") + 2  # behind it no comment ends, and the end would be looked for from every /*
    text = text[:end] + text[end:].replace("/*", "  ")
    gap = _GAP.get(language, rf"(?>(?:\s|{_COMMENT})*)")
    joined_after = re.compile(rf"{gap}(?:{_JOIN.get(language, chr(92) + '+')}|\)\s*\.\s*append\s*\(){gap}", re.S)
    tokens = [m for m in _TOKENS[language].finditer(text) if m.group(0)[0] in "\"'`" and not (language == "vb" and m.group(0)[0] == "'")
              or m.group(0).startswith("<<<")]
    has_sql = _has_statement(" ".join(m.group(0) for m in tokens))  # the query itself can be spread over many strings
    start_of = {m.start(): i for i, m in enumerate(tokens)}
    done, line, counted = -1, 1, 0
    for i, token in enumerate(tokens):
        if i <= done:
            continue
        whole, j = "", i
        before = text[max(0, token.start() - 60):token.start()].rstrip()
        while True:
            start = tokens[j].start()
            whole += _with_holes(language, tokens[j].group(0), text[max(0, start - 60):start].rstrip())
            link = joined_after.match(text, tokens[j].end())
            if not link:
                break
            if link.end() not in start_of:
                whole += OUT
                break
            j = start_of[link.end()]
        done = j
        if _FORMAT_CALL.search(before):
            whole = re.sub(r"%\d*\$?s|\{\d[^{}]*\}", OUT, whole)
        if _is_glued(whole, has_sql):
            line, counted = line + text.count("\n", counted, token.start()), token.start()
            yield line, "변수를 이어 붙인 SQL"


def _scan_mapper(text: str) -> Iterator[tuple[int, str]]:
    if not re.search(r"<(mapper|sqlMap)\b", text) or re.search(r"<configuration\b", text):  # the settings file names mappers too
        return
    plain = re.sub(r"<!--.*?(?:-->|\Z)", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    pattern = r"\$\{[^{}\n]+\}" if re.search(r"<mapper\b", text) else r"\$[\w.\[\]]+\$"
    line, counted = 1, 0
    for m in re.finditer(pattern, plain):
        line, counted = line + plain.count("\n", counted, m.start()), m.start()
        yield line, "매퍼에서 값을 그대로 끼워 넣음"


def scan_source(text: str, suffix: str) -> tuple[list[tuple[int, str]], int]:
    """Returns (findings as (line, kind), number of lines that carry a `sql-ok:` reason)."""
    language = LANGUAGE[suffix.lower()]
    if suffix.lower() == ".inc" and "<%" in text and not re.search(r"<\?(?!xml)", text):
        language = "vb"  # classic ASP keeps its functions in .inc files as well
    if language == "python":
        found = list(_scan_python(text))
    elif language == "xml":
        found = list(_scan_mapper(text))
    else:
        found = list(_scan_text(text, language))
    allowed = {n: bool(_COMMENT_LINE.match(line)) for n, line in enumerate(text.split("\n"), 1) if _ALLOWED.search(line)}
    # A reason behind other code belongs to that code and not to the next line
    kept = [f for f in sorted(set(found)) if f[0] not in allowed and not allowed.get(f[0] - 1)]
    return kept, len(allowed)


def _is_file(path: Path) -> bool:
    """Not for a pipe or a link to nothing. Opening what may not be looked at fails later, and that is reported."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError as error:
        return isinstance(error, PermissionError) or not os.path.islink(path)


def _is_link(path: str) -> bool:
    """A symbolic link, or a Windows junction, which os.walk() would follow, also in a circle."""
    try:
        info = os.lstat(path)
    except OSError:
        return False  # opening it fails as well, and that is reported
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == 0xA0000003


def source_files(paths: list[Path], closed: list[str]) -> Iterator[Path]:
    """The files to check. A folder that cannot be opened is added to `closed`."""
    for path in paths:
        if path.is_file():
            yield path
            continue
        for folder, folders, names in os.walk(path, onerror=lambda exc: closed.append(f"{exc.filename} (폴더를 열 수 없음)")):
            links = {name for name in folders if name not in SKIP_DIRS and _is_link(os.path.join(folder, name))}
            closed.extend(f"{os.path.join(folder, name)} (다른 폴더로 이어진 링크. 그 폴더를 따로 검사하세요)" for name in sorted(links))
            folders[:] = sorted(set(folders) - SKIP_DIRS - links)
            yield from (file for file in (Path(folder, name) for name in sorted(names))
                        if file.suffix.lower() in LANGUAGE and not file.name.endswith(".min.js") and _is_file(file))


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="글자를 이어 붙여 만든 SQL을 찾습니다. 읽기만 하고 아무것도 바꾸지 않습니다.")
    parser.add_argument("paths", nargs="*", type=Path, metavar="폴더나파일", help="소스 코드가 든 폴더나 파일. 예: src/")
    paths = parser.parse_args(argv).paths
    missing = [p for p in paths if not os.path.exists(p)]
    if not paths or missing:
        print(f"검사할 폴더나 파일이 없습니다: {', '.join(map(str, missing)) or '(경로를 적어 주세요)'}")
        return 2
    checked = found = unread = allowed = 0
    closed: list[str] = []
    for path in source_files(paths, closed):
        if path.suffix.lower() not in LANGUAGE:
            print(f"검사하지 못함: {path} (모르는 형식)")
            unread += 1
            continue
        try:
            raw = path.read_bytes()
            if len(raw) > MAX_BYTES:
                raise ValueError("너무 큼")
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("cp949")
            if "\0" in text:  # UTF-16 without a mark at the start
                raise ValueError("글자로 읽을 수 없음")
            findings, ok_lines = scan_source(text, path.suffix)
        except (OSError, ValueError, SyntaxError, RecursionError, MemoryError) as error:  # the last one: brackets in brackets
            print(f"검사하지 못함: {path} ({error if type(error) is ValueError else type(error).__name__})")
            unread += 1
            continue
        checked += 1
        allowed += ok_lines
        for line, kind in findings:
            print(f"{path}:{line}  {kind}")
        found += len(findings)
    for folder in closed:
        print(f"검사하지 못함: {folder}")
    unread += len(closed)
    print(f"파일 {checked}개 검사, 고칠 곳 {found}곳, 이유를 적고 허용한 줄 {allowed}곳, 검사하지 못한 파일 {unread}개")
    if found:
        print("고치는 법: 값은 글자로 이어 붙이지 말고 드라이버에 따로 넘깁니다. 예) WHERE id = ? 와 [id]")
        return 1
    return 2 if unread or not checked else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
